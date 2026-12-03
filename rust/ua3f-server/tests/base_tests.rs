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
use ua3f_rewrite::rewrite::new_rewriter;
use ua3f_server::base::BaseServer;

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
    let http_mode = client_request
        .windows(4)
        .any(|window| window == b"\r\n\r\n");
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
                    let headers_done = received.windows(4).any(|window| window == b"\r\n\r\n");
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
    let upstream_request = upstream_request
        .expect("upstream timeout")
        .expect("upstream");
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
    assert!(
        request_text.contains("user-agent: fff"),
        "request: {request_text}"
    );
    assert!(
        !request_text.contains("curl/8.0"),
        "request: {request_text}"
    );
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
    assert!(
        response_text.contains("server: ua3f"),
        "response: {response_text}"
    );
    assert!(
        !response_text.contains("nginx"),
        "response: {response_text}"
    );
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
    let client_read =
        tokio::time::timeout(Duration::from_secs(5), client_side.read(&mut buffer)).await;
    if let Ok(Ok(read)) = client_read {
        client_buffer.extend_from_slice(&buffer[..read]);
    }
    assert!(client_buffer.is_empty(), "client should see no response");

    let mut upstream_buffer = Vec::new();
    let upstream_read =
        tokio::time::timeout(Duration::from_secs(5), upstream_side.read(&mut buffer)).await;
    if let Ok(Ok(read)) = upstream_read {
        upstream_buffer.extend_from_slice(&buffer[..read]);
    }
    assert!(
        upstream_buffer.is_empty(),
        "upstream should receive nothing"
    );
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
    let (upstream_request, response) =
        run_link(server, client_hello.clone(), client_hello.clone()).await;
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
    assert!(
        request_text.contains("user-agent: ua3f/1.0"),
        "request: {request_text}"
    );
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
        rewrite_mode: RewriteMode::Global,
        ..Default::default()
    };
    cfg.mitm.enabled = true;
    cfg.mitm.ca_p12_base64 = p12;
    cfg.mitm.ca_passphrase = "ua3f".to_string();
    cfg.mitm.hostname = "example.com:0".to_string();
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
    let server_for_task = server.clone();
    let server_task = tokio::spawn(async move {
        server_for_task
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
    // Go caches the destination when the ClientHello is detected; a later
    // Global-mode connection to the same address is raw-forwarded.
    assert!(
        server.cache.contains_key(&upstream_addr.to_string()),
        "intercepted destination must be in the cache"
    );
}

/// Builds a MitM-enabled config whose CA is `ca`.
fn mitm_config(ca: &Ca, mode: RewriteMode, hostname: &str) -> Config {
    let p12 = ca.encode_p12("ua3f").expect("p12");
    let mut cfg = Config {
        rewrite_mode: mode,
        ..Default::default()
    };
    cfg.mitm.enabled = true;
    cfg.mitm.ca_p12_base64 = p12;
    cfg.mitm.ca_passphrase = "ua3f".to_string();
    cfg.mitm.hostname = if hostname.contains(':') {
        hostname.to_string()
    } else {
        // The test upstream listens on an ephemeral port; `:0` matches any
        // port (Go's hostname filter defaults to 443 only).
        format!("{hostname}:0")
    };
    cfg.mitm.insecure_skip_verify = true;
    cfg
}

fn server_with_mitm(
    cfg: Config,
    rewriter: Arc<dyn ua3f_core::common::Rewriter>,
    recorder: Arc<Recorder>,
) -> Arc<BaseServer> {
    let middle_man = MiddleMan::new(&cfg).expect("middle man").expect("enabled");
    Arc::new(BaseServer::new(
        Arc::new(cfg),
        rewriter,
        recorder,
        Some(Arc::new(middle_man)),
    ))
}

fn tls_client_connector(ca: &Ca) -> tokio_rustls::TlsConnector {
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(rustls::pki_types::CertificateDer::from(
            ca.cert_der().expect("ca der"),
        ))
        .expect("trust root");
    let client_config = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tokio_rustls::TlsConnector::from(Arc::new(client_config))
}

/// A TLS server that accepts one connection, reads a plaintext request and
/// answers `ok`, returning the request text.
async fn spawn_tls_upstream(
    ca: &Arc<Ca>,
    hostname: &'static str,
) -> (std::net::SocketAddr, tokio::task::JoinHandle<String>) {
    let cert_manager = CertManager::new(ca.clone());
    let accept_config = cert_manager
        .get_certificate_for_host(hostname)
        .expect("certificate");
    let acceptor = tokio_rustls::TlsAcceptor::from(accept_config);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        let mut tls = acceptor.accept(stream).await.expect("tls accept");
        let mut buffer = [0u8; 4096];
        let read = tls.read(&mut buffer).await.expect("read request");
        tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .await
            .expect("write response");
        String::from_utf8_lossy(&buffer[..read]).to_string()
    });
    (addr, task)
}

#[tokio::test]
async fn direct_mode_never_intercepts_tls() {
    // The upstream presents a certificate from a different CA than the MitM
    // CA. If Direct mode intercepted, the client (trusting only the upstream
    // CA) would reject the substituted certificate.
    let mitm_ca = Arc::new(Ca::generate().expect("mitm ca"));
    let upstream_ca = Arc::new(Ca::generate().expect("upstream ca"));
    let cfg = mitm_config(&mitm_ca, RewriteMode::Direct, "example.com");
    let recorder = Arc::new(Recorder::new());
    let rewriter = new_rewriter(&cfg, Some(recorder.clone())).expect("rewriter");
    let server = server_with_mitm(cfg, rewriter, recorder);

    let (upstream_addr, upstream) = spawn_tls_upstream(&upstream_ca, "example.com").await;
    let (client_side, middle_client) = tokio::io::duplex(64 * 1024);
    let upstream_conn = TcpStream::connect(upstream_addr).await.expect("connect");
    let server_for_task = server.clone();
    let server_task = tokio::spawn(async move {
        server_for_task
            .serve_conn_link(
                Box::new(TestStream(middle_client)),
                Box::new(TcpConn::new(upstream_conn).expect("tcp")),
                "127.0.0.1:1111".to_string(),
                upstream_addr.to_string(),
                Protocol::Tcp,
            )
            .await;
    });

    let connector = tls_client_connector(&upstream_ca);
    let domain = rustls::pki_types::ServerName::try_from("example.com").expect("server name");
    let mut tls_client = tokio::time::timeout(
        Duration::from_secs(10),
        connector.connect(domain, client_side),
    )
    .await
    .expect("client handshake timeout")
    .expect("Direct mode must relay the upstream certificate");
    tls_client
        .write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
        .await
        .expect("write request");
    let mut response = Vec::new();
    let mut buffer = [0u8; 1024];
    let read = tokio::time::timeout(Duration::from_secs(10), tls_client.read(&mut buffer))
        .await
        .expect("response timeout")
        .expect("read response");
    response.extend_from_slice(&buffer[..read]);
    assert!(
        String::from_utf8_lossy(&response).starts_with("HTTP/1.1 200 OK"),
        "response: {:?}",
        String::from_utf8_lossy(&response)
    );
    let upstream_request = upstream.await.expect("upstream");
    assert!(upstream_request.starts_with("GET / HTTP/1.1"));
    drop(tls_client);
    let _ = tokio::time::timeout(Duration::from_secs(5), server_task).await;
    assert!(
        !server.cache.contains_key(&upstream_addr.to_string()),
        "Direct mode must not cache/intercept"
    );
}

#[tokio::test]
async fn rule_mode_intercepts_even_when_destination_is_cached() {
    let ca = Arc::new(Ca::generate().expect("ca"));
    let mut cfg = mitm_config(&ca, RewriteMode::Rule, "example.com");
    cfg.header_rules = vec![replace_rule(
        "HEADER-KEYWORD",
        "User-Agent",
        "curl",
        "User-Agent",
        "FFF",
        "REQUEST",
    )];
    let recorder = Arc::new(Recorder::new());
    let rewriter = new_rewriter(&cfg, Some(recorder.clone())).expect("rewriter");
    let server = server_with_mitm(cfg, rewriter, recorder);

    let (upstream_addr, upstream) = spawn_tls_upstream(&ca, "example.com").await;
    // A previous connection would have populated the cache; Rule mode must
    // ignore it and run rules again.
    server.cache.insert(upstream_addr.to_string(), ());

    let (client_side, middle_client) = tokio::io::duplex(64 * 1024);
    let upstream_conn = TcpStream::connect(upstream_addr).await.expect("connect");
    let server_for_task = server.clone();
    let server_task = tokio::spawn(async move {
        server_for_task
            .serve_conn_link(
                Box::new(TestStream(middle_client)),
                Box::new(TcpConn::new(upstream_conn).expect("tcp")),
                "127.0.0.1:1111".to_string(),
                upstream_addr.to_string(),
                Protocol::Tcp,
            )
            .await;
    });

    let connector = tls_client_connector(&ca);
    let domain = rustls::pki_types::ServerName::try_from("example.com").expect("server name");
    let mut tls_client = tokio::time::timeout(
        Duration::from_secs(10),
        connector.connect(domain, client_side),
    )
    .await
    .expect("client handshake timeout")
    .expect("client tls");
    tls_client
        .write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: curl/8.0\r\n\r\n")
        .await
        .expect("write request");
    let mut buffer = [0u8; 1024];
    let _ = tokio::time::timeout(Duration::from_secs(10), tls_client.read(&mut buffer))
        .await
        .expect("response timeout")
        .expect("read response");

    let upstream_request = upstream.await.expect("upstream");
    let request_text = upstream_request.to_lowercase();
    assert!(
        request_text.contains("user-agent: fff"),
        "Rule mode must intercept a cached destination: {request_text:?}"
    );
    assert!(
        !request_text.contains("curl/8.0"),
        "request: {request_text:?}"
    );
    drop(tls_client);
    let _ = tokio::time::timeout(Duration::from_secs(5), server_task).await;
}

#[tokio::test]
async fn global_mode_cache_hit_forwards_raw_tls() {
    let ca = Arc::new(Ca::generate().expect("ca"));
    let cfg = mitm_config(&ca, RewriteMode::Global, "example.com");
    let recorder = Arc::new(Recorder::new());
    let rewriter = new_rewriter(&cfg, Some(recorder.clone())).expect("rewriter");
    let server = server_with_mitm(cfg, rewriter, recorder);
    server.cache.insert("127.0.0.1:2222".to_string(), ());

    let client_hello = vec![
        0x16, 0x03, 0x01, 0x00, 0x2f, 0x01, 0x00, 0x00, 0x2b, 0x03, 0x03, 0xaa, 0xbb, 0xcc, 0xdd,
    ];
    let (upstream_request, response) =
        run_link(server, client_hello.clone(), client_hello.clone()).await;
    assert_eq!(
        upstream_request, client_hello,
        "cached Global host must be raw TLS"
    );
    assert_eq!(response, client_hello);
}

#[tokio::test]
async fn global_mode_server_first_is_forwarded_before_client_sniff() {
    let ca = Arc::new(Ca::generate().expect("ca"));
    let cfg = mitm_config(&ca, RewriteMode::Global, "example.com");
    let recorder = Arc::new(Recorder::new());
    let rewriter = new_rewriter(&cfg, Some(recorder.clone())).expect("rewriter");
    let server = server_with_mitm(cfg, rewriter, recorder);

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

    // The server speaks first (SMTP/MySQL/SSH-style greeting).
    upstream_side
        .write_all(b"220 smtp.example ESMTP ready\r\n")
        .await
        .expect("write greeting");
    let mut buffer = [0u8; 1024];
    let read = tokio::time::timeout(Duration::from_secs(5), client_side.read(&mut buffer))
        .await
        .expect("server-first greeting must not be blocked by ClientHello sniffing")
        .expect("read greeting");
    assert_eq!(&buffer[..read], b"220 smtp.example ESMTP ready\r\n");

    client_side
        .write_all(b"HELO client.example\r\n")
        .await
        .expect("write client data");
    let read = tokio::time::timeout(Duration::from_secs(5), upstream_side.read(&mut buffer))
        .await
        .expect("client bytes must be relayed")
        .expect("read client data");
    assert_eq!(&buffer[..read], b"HELO client.example\r\n");

    drop(client_side);
    drop(upstream_side);
    let _ = tokio::time::timeout(Duration::from_secs(5), server_task).await;
}

/// Minimal ClientHello with an SNI but without the extensions modern rustls
/// requires, so the server-side handshake fails after the sniffer accepts it.
fn minimal_client_hello(sni: &str) -> Vec<u8> {
    let sni_bytes = sni.as_bytes();
    let mut entry = vec![0x00];
    entry.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
    entry.extend_from_slice(sni_bytes);
    let mut list = Vec::new();
    list.extend_from_slice(&(entry.len() as u16).to_be_bytes());
    list.extend_from_slice(&entry);
    let mut extension = vec![0x00, 0x00];
    extension.extend_from_slice(&(list.len() as u16).to_be_bytes());
    extension.extend_from_slice(&list);
    let mut extensions = Vec::new();
    extensions.extend_from_slice(&(extension.len() as u16).to_be_bytes());
    extensions.extend_from_slice(&extension);

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&[0x00; 32]);
    body.push(0x00);
    body.extend_from_slice(&[0x00, 0x02]);
    body.extend_from_slice(&[0x00, 0x2f]);
    body.push(0x01);
    body.push(0x00);
    body.extend_from_slice(&extensions);

    let mut handshake = vec![0x01];
    let len = body.len();
    handshake.extend_from_slice(&[(len >> 16) as u8, (len >> 8) as u8, len as u8]);
    handshake.extend_from_slice(&body);

    let mut record = vec![0x16, 0x03, 0x01];
    let len = handshake.len();
    record.extend_from_slice(&[(len >> 8) as u8, len as u8]);
    record.extend_from_slice(&handshake);
    record
}

#[tokio::test]
async fn mitm_handshake_failure_relays_raw_client_hello() {
    let ca = Arc::new(Ca::generate().expect("ca"));
    let cfg = mitm_config(&ca, RewriteMode::Global, "example.com");
    let recorder = Arc::new(Recorder::new());
    let rewriter = new_rewriter(&cfg, Some(recorder.clone())).expect("rewriter");
    let server = server_with_mitm(cfg, rewriter, recorder);

    // Raw upstream endpoint: assert the sniffed ClientHello is replayed.
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let upstream_addr = listener.local_addr().expect("addr");
    let client_hello = minimal_client_hello("example.com");
    let expected = client_hello.clone();
    let upstream = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept");
        let mut received = Vec::new();
        let mut buffer = [0u8; 4096];
        while received.len() < expected.len() {
            let read = stream.read(&mut buffer).await.expect("read");
            if read == 0 {
                break;
            }
            received.extend_from_slice(&buffer[..read]);
        }
        received
    });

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
        .write_all(&client_hello)
        .await
        .expect("write client hello");
    let received = tokio::time::timeout(Duration::from_secs(10), upstream)
        .await
        .expect("upstream timeout")
        .expect("upstream");
    assert_eq!(
        received, client_hello,
        "fail-open must replay the sniffed ClientHello to the upstream"
    );
    drop(client_side);
    let _ = tokio::time::timeout(Duration::from_secs(5), server_task).await;
}

/// Records what the rewriter observes for intercepted requests.
struct RecordingRewriter {
    seen: std::sync::Mutex<Vec<(Protocol, bool, String)>>,
}

impl ua3f_core::common::Rewriter for RecordingRewriter {
    fn rewrite_request(
        &self,
        metadata: &mut ua3f_core::common::Metadata,
    ) -> ua3f_core::common::RewriteDecision {
        let protocol = metadata
            .conn_link
            .as_ref()
            .map(|link| link.protocol())
            .unwrap_or(Protocol::Tcp);
        let tls = metadata
            .request
            .as_ref()
            .map(|request| request.tls)
            .unwrap_or(false);
        self.seen
            .lock()
            .expect("seen lock")
            .push((protocol, tls, metadata.url()));
        ua3f_core::common::RewriteDecision::default()
    }

    fn rewrite_response(
        &self,
        _metadata: &mut ua3f_core::common::Metadata,
    ) -> ua3f_core::common::RewriteDecision {
        ua3f_core::common::RewriteDecision::default()
    }

    fn serve_request(&self) -> bool {
        true
    }

    fn serve_response(&self) -> bool {
        false
    }

    fn header_rules(&self) -> Vec<Arc<dyn ua3f_core::common::Rule>> {
        Vec::new()
    }

    fn body_rules(&self) -> Vec<Arc<dyn ua3f_core::common::Rule>> {
        Vec::new()
    }

    fn redirect_rules(&self) -> Vec<Arc<dyn ua3f_core::common::Rule>> {
        Vec::new()
    }
}

async fn read_until_contains(stream: &mut DuplexStream, needle: &[u8]) -> Vec<u8> {
    let mut received = Vec::new();
    let mut buffer = [0u8; 4096];
    loop {
        if received
            .windows(needle.len())
            .any(|window| window == needle)
        {
            return received;
        }
        match tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buffer)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => return received,
            Ok(Ok(read)) => received.extend_from_slice(&buffer[..read]),
        }
    }
}

#[tokio::test]
async fn expect_continue_answers_after_rules_and_forwards_the_body() {
    let cfg = Config {
        rewrite_mode: RewriteMode::Rule,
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
        .write_all(
            b"POST /submit HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\nExpect: 100-continue\r\n\r\n",
        )
        .await
        .expect("write headers");
    let interim = read_until_contains(&mut client_side, b"\r\n\r\n").await;
    assert_eq!(
        interim, b"HTTP/1.1 100 Continue\r\n\r\n",
        "base mode must answer 100-continue before reading the body"
    );

    client_side.write_all(b"hello").await.expect("write body");

    let head = read_until_contains(&mut upstream_side, b"\r\n\r\n").await;
    let head_text = String::from_utf8_lossy(&head).to_lowercase();
    assert!(
        head_text.starts_with("post /submit http/1.1"),
        "{head_text}"
    );
    assert!(
        !head_text.contains("expect:"),
        "Expect must be removed before forwarding: {head_text}"
    );
    assert!(
        head_text.contains("content-length: 5"),
        "framing must be preserved: {head_text}"
    );
    let body = read_until_contains(&mut upstream_side, b"hello").await;
    assert!(
        head.windows(5).any(|window| window == b"hello")
            || body.windows(5).any(|window| window == b"hello"),
        "upstream did not receive the body: {:?}",
        String::from_utf8_lossy(&body)
    );

    upstream_side
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
        .await
        .expect("write response");
    let response = read_until_contains(&mut client_side, b"ok").await;
    assert!(String::from_utf8_lossy(&response).contains("200 OK"));
    drop(client_side);
    drop(upstream_side);
    let _ = tokio::time::timeout(Duration::from_secs(5), server_task).await;
}

#[tokio::test]
async fn expect_continue_reject_gets_no_interim_response() {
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
        .write_all(
            b"POST /submit HTTP/1.1\r\nHost: example.com\r\nUser-Agent: curl/8.0\r\nContent-Length: 5\r\nExpect: 100-continue\r\n\r\n",
        )
        .await
        .expect("write headers");

    let mut buffer = [0u8; 128];
    let first = tokio::time::timeout(Duration::from_millis(400), client_side.read(&mut buffer))
        .await
        .expect("Reject must not block behind a body read");
    match first {
        Ok(0) | Err(_) => {}
        Ok(read) => assert!(
            !buffer[..read].starts_with(b"HTTP/1.1 100"),
            "Reject must not receive a 100 Continue: {:?}",
            String::from_utf8_lossy(&buffer[..read])
        ),
    }

    let mut upstream_buffer = [0u8; 128];
    let upstream_read = tokio::time::timeout(
        Duration::from_millis(300),
        upstream_side.read(&mut upstream_buffer),
    )
    .await;
    if let Ok(Ok(read)) = upstream_read {
        assert_eq!(read, 0, "Rejected request must not reach the upstream");
    }
    drop(client_side);
    drop(upstream_side);
    let _ = tokio::time::timeout(Duration::from_secs(5), server_task).await;
}

#[tokio::test]
async fn mitm_request_is_https_and_records_https_protocol() {
    let ca = Arc::new(Ca::generate().expect("ca"));
    let cfg = mitm_config(&ca, RewriteMode::Global, "example.com");
    let recorder = Arc::new(Recorder::new());
    let rewriter = Arc::new(RecordingRewriter {
        seen: std::sync::Mutex::new(Vec::new()),
    });
    let server = server_with_mitm(cfg, rewriter.clone(), recorder);

    let (upstream_addr, upstream) = spawn_tls_upstream(&ca, "example.com").await;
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

    let connector = tls_client_connector(&ca);
    let domain = rustls::pki_types::ServerName::try_from("example.com").expect("server name");
    let mut tls_client = tokio::time::timeout(
        Duration::from_secs(10),
        connector.connect(domain, client_side),
    )
    .await
    .expect("client handshake timeout")
    .expect("client tls");
    tls_client
        .write_all(b"GET /path HTTP/1.1\r\nHost: example.com\r\n\r\n")
        .await
        .expect("write request");
    let mut buffer = [0u8; 1024];
    let _ = tokio::time::timeout(Duration::from_secs(10), tls_client.read(&mut buffer))
        .await
        .expect("response timeout")
        .expect("read response");
    let _ = upstream.await.expect("upstream");
    drop(tls_client);
    let _ = tokio::time::timeout(Duration::from_secs(5), server_task).await;

    let seen = rewriter.seen.lock().expect("seen lock").clone();
    assert_eq!(seen.len(), 1, "decrypted request must be parsed as HTTP");
    let (protocol, tls, url) = &seen[0];
    assert_eq!(
        *protocol,
        Protocol::Https,
        "ConnLink protocol must become HTTPS"
    );
    assert!(*tls, "request.tls must be true");
    assert_eq!(
        url, "https://example.com/path",
        "Metadata::url must be https"
    );
}

// ---------------------------------------------------------------------------
// Request-body materialisation for redirects (R1) and writer backpressure (R3)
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

fn redirect_rule(match_value: &str, target: &str) -> Rule {
    redirect_rule_for("REDIRECT-HEADER", match_value, target)
}

/// Reads one HTTP/1.1 request (head plus `Content-Length` body) from a
/// blocking test upstream.
fn read_http_request(stream: &mut std::net::TcpStream) -> (String, Vec<u8>) {
    use std::io::Read;

    let mut data = Vec::new();
    let mut buffer = [0u8; 16 * 1024];
    let head_end = loop {
        if let Some(index) = data.windows(4).position(|window| window == b"\r\n\r\n") {
            break index + 4;
        }
        let read = stream.read(&mut buffer).expect("read request head");
        assert_ne!(read, 0, "upstream closed before the request head");
        data.extend_from_slice(&buffer[..read]);
    };
    let head = String::from_utf8_lossy(&data[..head_end]).to_string();
    let lower = head.to_ascii_lowercase();
    let length = lower
        .lines()
        .find_map(|line| line.strip_prefix("content-length:"))
        .and_then(|value| value.trim().parse::<usize>().ok())
        .unwrap_or(0);
    while data.len() < head_end + length {
        let read = stream.read(&mut buffer).expect("read request body");
        assert_ne!(read, 0, "upstream closed before the request body");
        data.extend_from_slice(&buffer[..read]);
    }
    (head, data[head_end..head_end + length].to_vec())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn post_body_survives_cross_host_redirect() {
    use std::io::Write;
    use std::net::TcpListener;

    let body = b"exact-request-body-\x00-\xff-payload".to_vec();
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    let expected = body.clone();
    let target = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        let (head, body) = read_http_request(&mut stream);
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nredirected")
            .expect("response");
        (head, body)
    });

    let cfg = Config {
        rewrite_mode: RewriteMode::Rule,
        url_redirect_rules: vec![redirect_rule(
            r"^http://example\.com",
            &format!("http://127.0.0.1:{port}"),
        )],
        ..Default::default()
    };
    let server = build_server(cfg).await;
    let (mut client_side, middle_client) = tokio::io::duplex(64 * 1024);
    let (middle_server, mut origin_side) = tokio::io::duplex(64 * 1024);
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

    let head = format!(
        "POST /upload HTTP/1.1\r\nHost: example.com\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    client_side
        .write_all(head.as_bytes())
        .await
        .expect("write head");
    client_side.write_all(&body).await.expect("write body");

    let response = tokio::time::timeout(
        Duration::from_secs(10),
        read_until_contains(&mut client_side, b"redirected"),
    )
    .await
    .expect("client response timeout");
    let response = String::from_utf8_lossy(&response).to_string();
    assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");

    let (head, received) = target.join().expect("target");
    assert!(
        head.starts_with("POST /upload HTTP/1.1\r\n"),
        "redirected request: {head}"
    );
    assert_eq!(
        received, expected,
        "cross-host REDIRECT-HEADER must forward the exact request body"
    );

    // The redirect was terminal: nothing may be forwarded to the origin.
    let mut origin_buffer = [0u8; 64];
    if let Ok(Ok(read)) = tokio::time::timeout(
        Duration::from_millis(300),
        origin_side.read(&mut origin_buffer),
    )
    .await
    {
        assert_eq!(
            read,
            0,
            "origin received bytes after a terminal redirect: {:?}",
            String::from_utf8_lossy(&origin_buffer[..read])
        );
    }

    drop(client_side);
    drop(origin_side);
    let _ = tokio::time::timeout(Duration::from_secs(5), server_task).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expect_continue_cross_host_redirect_forwards_the_body() {
    use std::io::Write;
    use std::net::TcpListener;

    let body = b"expect-continue-body-\x00-\xff-payload".to_vec();
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    let expected = body.clone();
    let target = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        let (head, body) = read_http_request(&mut stream);
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nredirected")
            .expect("response");
        (head, body)
    });

    let cfg = Config {
        rewrite_mode: RewriteMode::Rule,
        url_redirect_rules: vec![redirect_rule(
            r"^http://example\.com",
            &format!("http://127.0.0.1:{port}"),
        )],
        ..Default::default()
    };
    let server = build_server(cfg).await;
    let (mut client_side, middle_client) = tokio::io::duplex(64 * 1024);
    let (middle_server, mut origin_side) = tokio::io::duplex(64 * 1024);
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

    let head = format!(
        "POST /upload HTTP/1.1\r\nHost: example.com\r\nContent-Length: {}\r\nExpect: 100-continue\r\n\r\n",
        body.len()
    );
    client_side
        .write_all(head.as_bytes())
        .await
        .expect("write head");
    // The body must not be sent until the proxy answers the expectation.
    let interim = tokio::time::timeout(
        Duration::from_secs(2),
        read_until_contains(&mut client_side, b"\r\n\r\n"),
    )
    .await
    .expect("100-continue timeout");
    assert_eq!(
        interim, b"HTTP/1.1 100 Continue\r\n\r\n",
        "rejecting the expectation would lose the buffered body"
    );
    client_side.write_all(&body).await.expect("write body");

    let response = tokio::time::timeout(
        Duration::from_secs(10),
        read_until_contains(&mut client_side, b"redirected"),
    )
    .await
    .expect("client response timeout");
    let response = String::from_utf8_lossy(&response).to_string();
    assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");

    let (head, received) = target.join().expect("target");
    assert!(
        !head.to_ascii_lowercase().contains("\r\nexpect:"),
        "the interim Expect must not be forwarded: {head}"
    );
    assert_eq!(
        received, expected,
        "the redirect target must receive the exact buffered body"
    );

    let mut origin_buffer = [0u8; 64];
    if let Ok(Ok(read)) = tokio::time::timeout(
        Duration::from_millis(300),
        origin_side.read(&mut origin_buffer),
    )
    .await
    {
        assert_eq!(
            read,
            0,
            "origin received bytes after a terminal redirect: {:?}",
            String::from_utf8_lossy(&origin_buffer[..read])
        );
    }

    drop(client_side);
    drop(origin_side);
    let _ = tokio::time::timeout(Duration::from_secs(5), server_task).await;
}

#[tokio::test]
async fn post_without_redirect_rules_still_streams_the_body() {
    let cfg = Config {
        rewrite_mode: RewriteMode::Rule,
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
        .write_all(b"POST /stream HTTP/1.1\r\nHost: example.com\r\nContent-Length: 10\r\n\r\n")
        .await
        .expect("write head");
    let head = tokio::time::timeout(
        Duration::from_secs(5),
        read_until_contains(&mut upstream_side, b"\r\n\r\n"),
    )
    .await
    .expect("the head must reach the upstream before the body");
    assert!(
        String::from_utf8_lossy(&head).starts_with("POST /stream HTTP/1.1"),
        "{:?}",
        String::from_utf8_lossy(&head)
    );

    client_side
        .write_all(b"0123456789")
        .await
        .expect("write body");
    let body = tokio::time::timeout(
        Duration::from_secs(5),
        read_until_contains(&mut upstream_side, b"0123456789"),
    )
    .await
    .expect("streamed body timeout");
    assert!(
        body.windows(10).any(|window| window == b"0123456789"),
        "upstream did not receive the streamed body: {:?}",
        String::from_utf8_lossy(&body)
    );

    upstream_side
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
        .await
        .expect("response");
    let response = read_until_contains(&mut client_side, b"ok").await;
    assert!(String::from_utf8_lossy(&response).contains("200 OK"));
    drop(client_side);
    drop(upstream_side);
    let _ = tokio::time::timeout(Duration::from_secs(5), server_task).await;
}

#[tokio::test]
async fn redirect_302_and_307_answer_before_the_request_body() {
    // Larger than the 64 MiB buffered-body cap: a 302/307 must be decided from
    // the request head, not after trying to read the body.
    const WITHHELD_BODY_LEN: usize = 1024 * 1024 * 1024;

    for (action_name, status) in [
        ("REDIRECT-302", "HTTP/1.1 302 Found"),
        ("REDIRECT-307", "HTTP/1.1 307 Temporary Redirect"),
    ] {
        let cfg = Config {
            rewrite_mode: RewriteMode::Rule,
            url_redirect_rules: vec![redirect_rule_for(
                action_name,
                r"^http://example\.com",
                "http://redirect.example/new",
            )],
            ..Default::default()
        };
        let server = build_server(cfg).await;
        let (mut client_side, middle_client) = tokio::io::duplex(64 * 1024);
        let (middle_server, mut origin_side) = tokio::io::duplex(64 * 1024);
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

        let head = format!(
            "POST /upload HTTP/1.1\r\nHost: example.com\r\nContent-Length: {WITHHELD_BODY_LEN}\r\n\r\n"
        );
        client_side
            .write_all(head.as_bytes())
            .await
            .expect("write head");
        // Do not send the body: the redirect response must arrive anyway.
        let response = tokio::time::timeout(
            Duration::from_secs(3),
            read_until_contains(&mut client_side, b"\r\n\r\n"),
        )
        .await
        .unwrap_or_else(|_| panic!("{action_name} waited for the withheld body"));
        let response = String::from_utf8_lossy(&response).to_string();
        assert!(
            response.starts_with(status),
            "{action_name} response: {response:?}"
        );
        assert!(
            response.contains("Location: http://redirect.example/new/upload\r\n"),
            "{action_name} response: {response:?}"
        );

        let mut origin_buffer = [0u8; 64];
        if let Ok(Ok(read)) = tokio::time::timeout(
            Duration::from_millis(300),
            origin_side.read(&mut origin_buffer),
        )
        .await
        {
            assert_eq!(
                read, 0,
                "origin received the request after a {action_name} decision"
            );
        }

        drop(client_side);
        drop(origin_side);
        let _ = tokio::time::timeout(Duration::from_secs(5), server_task).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn slow_client_receives_the_complete_redirect_response() {
    use std::io::Write;
    use std::net::TcpListener;

    // More than the writer queue can hold (256 messages): the redirect
    // action must wait for the writer task instead of truncating.
    let body_len = 4 * 1024 * 1024 + 256 * 1024;
    let marker = b"END-OF-REDIRECT";
    let total_len = body_len + marker.len();
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    let target = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        let _ = read_http_request(&mut stream);
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {total_len}\r\n\r\n"
        );
        stream.write_all(head.as_bytes()).expect("headers");
        let chunk = vec![b'a'; 64 * 1024];
        let mut written = 0;
        while written < body_len {
            let take = (body_len - written).min(chunk.len());
            stream.write_all(&chunk[..take]).expect("body chunk");
            written += take;
        }
        stream.write_all(marker).expect("marker");
    });

    let cfg = Config {
        rewrite_mode: RewriteMode::Rule,
        url_redirect_rules: vec![redirect_rule(
            r"^http://example\.com",
            &format!("http://127.0.0.1:{port}"),
        )],
        ..Default::default()
    };
    let server = build_server(cfg).await;
    let (mut client_side, middle_client) = tokio::io::duplex(64 * 1024);
    let (middle_server, mut origin_side) = tokio::io::duplex(64 * 1024);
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
        .write_all(b"GET /large HTTP/1.1\r\nHost: example.com\r\n\r\n")
        .await
        .expect("write request");
    // Let the redirect fill the writer queue before the slow client reads.
    tokio::time::sleep(Duration::from_millis(300)).await;

    let mut response = Vec::new();
    let mut read_buffer = [0u8; 256 * 1024];
    loop {
        let read =
            tokio::time::timeout(Duration::from_secs(10), client_side.read(&mut read_buffer))
                .await
                .expect("slow client stalled")
                .expect("client read");
        if read == 0 {
            break;
        }
        response.extend_from_slice(&read_buffer[..read]);
        // Only the tail can contain a marker split across reads; avoid an
        // O(n^2) full-buffer scan in a debug build.
        let tail = response.len().saturating_sub(read + 14);
        if response[tail..]
            .windows(15)
            .any(|window| window == b"END-OF-REDIRECT")
        {
            break;
        }
    }
    let response = String::from_utf8_lossy(&response).to_string();
    assert!(
        response.starts_with("HTTP/1.1 200 OK"),
        "response: {:?}",
        response.get(..64).unwrap_or(&response)
    );
    assert!(
        response.contains(&format!("Content-Length: {total_len}\r\n")),
        "response head lost its framing: {:?}",
        response.get(..256).unwrap_or(&response)
    );
    assert!(
        response.ends_with("END-OF-REDIRECT"),
        "redirect response was truncated after {} bytes",
        response.len()
    );

    let mut origin_buffer = [0u8; 64];
    if let Ok(Ok(read)) = tokio::time::timeout(
        Duration::from_millis(300),
        origin_side.read(&mut origin_buffer),
    )
    .await
    {
        assert_eq!(
            read,
            0,
            "origin received a replayed request after a redirect: {:?}",
            String::from_utf8_lossy(&origin_buffer[..read])
        );
    }

    target.join().expect("target");
    drop(client_side);
    drop(origin_side);
    let _ = tokio::time::timeout(Duration::from_secs(5), server_task).await;
}
