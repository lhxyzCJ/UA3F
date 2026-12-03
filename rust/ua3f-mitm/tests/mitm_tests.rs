//! Integration tests for the MitM unit (port of `internal/mitm/mitm_test.go`).

use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use base64::Engine as _;
use openssl::nid::Nid;
use openssl::x509::{X509KeyUsage, X509};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, RootCertStore, SignatureScheme};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio_rustls::{TlsAcceptor, TlsConnector};

use ua3f_core::common::ConnStream;
use ua3f_core::config::{Config, MitMConfig};
use ua3f_mitm::mitm::{Ca, CertManager, HostnameFilter, MiddleMan, MitmOutcome};

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// A duplex stream that can be handed to the MitM layer as a `ConnStream`.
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

fn test_config(ca: &Ca, hostname: &str, insecure_skip_verify: bool) -> Config {
    Config {
        mitm: MitMConfig {
            enabled: true,
            hostname: hostname.to_string(),
            ca_p12_base64: ca.encode_p12("test-pass").expect("encode p12"),
            ca_passphrase: "test-pass".to_string(),
            insecure_skip_verify,
            ..Default::default()
        },
        ..Default::default()
    }
}

fn cn_of(cert: &X509) -> String {
    cert.subject_name()
        .entries_by_nid(Nid::COMMONNAME)
        .next()
        .and_then(|entry| entry.data().to_string().ok())
        .unwrap_or_default()
}

fn dns_names(cert: &X509) -> Vec<String> {
    cert.subject_alt_names()
        .map(|names| {
            names
                .iter()
                .filter_map(|name| name.dnsname().map(|value| value.to_string()))
                .collect()
        })
        .unwrap_or_default()
}

fn ip_names(cert: &X509) -> Vec<Vec<u8>> {
    cert.subject_alt_names()
        .map(|names| {
            names
                .iter()
                .filter_map(|name| name.ipaddress().map(|value| value.to_vec()))
                .collect()
        })
        .unwrap_or_default()
}

/// Performs a TLS handshake against a `CertManager` certificate and returns
/// the certificate chain the server presented.
async fn fetch_chain(manager: &CertManager, host: &str) -> Vec<Vec<u8>> {
    let (client_side, server_side) = tokio::io::duplex(64 * 1024);
    let acceptor = TlsAcceptor::from(manager.get_certificate_for_host(host).expect("host cert"));
    let server = tokio::spawn(async move {
        if let Ok(mut tls) = acceptor.accept(TestStream(server_side)).await {
            let _ = tls.shutdown().await;
        }
    });

    let captured: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
    let verifier = Arc::new(CapturingVerifier {
        certs: captured.clone(),
    });
    let client_config = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(client_config));
    let server_name = ServerName::try_from(host.to_string()).expect("server name");
    let client = tokio::spawn(async move {
        let mut tls = connector
            .connect(server_name, TestStream(client_side))
            .await
            .expect("client handshake");
        tls.shutdown().await.ok();
    });

    client.await.expect("client task");
    server.await.expect("server task");
    let chain = captured.lock().unwrap().clone();
    chain
}

#[derive(Debug)]
struct CapturingVerifier {
    certs: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl ServerCertVerifier for CapturingVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let mut certs = self.certs.lock().unwrap();
        certs.clear();
        certs.push(end_entity.as_ref().to_vec());
        for intermediate in intermediates {
            certs.push(intermediate.as_ref().to_vec());
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
            SignatureScheme::ED25519,
        ]
    }
}

// ---------------------------------------------------------------------------
// CA / certificate tests
// ---------------------------------------------------------------------------

#[test]
fn generate_ca() {
    let ca = Ca::generate().expect("generate CA");
    let cert = ca.certificate();

    assert_eq!(cn_of(cert), "UA3F Generated Root CA");
    assert_eq!(cert.version(), 2);
    let key_usage = cert.key_usage().expect("key usage");
    assert!(key_usage.contains(X509KeyUsage::KEY_CERT_SIGN));
    assert!(key_usage.contains(X509KeyUsage::CRL_SIGN));
    assert!(!key_usage.contains(X509KeyUsage::DIGITAL_SIGNATURE));
}

#[test]
fn cert_manager_chains_leaf_and_ca() {
    let ca = Arc::new(Ca::generate().expect("generate CA"));
    let manager = CertManager::new(ca.clone());

    let chain = futures_lite_block_on(fetch_chain(&manager, "example.com"));
    assert_eq!(chain.len(), 2, "leaf + CA expected");

    let leaf = X509::from_der(&chain[0]).expect("leaf der");
    assert_eq!(cn_of(&leaf), "example.com");
    assert_eq!(dns_names(&leaf), vec!["example.com".to_string()]);

    // The CA signs the leaf.
    let ca_key = ca.certificate().public_key().expect("ca public key");
    assert!(leaf.verify(&ca_key).expect("verify signature"));

    // The second chain element is the CA certificate.
    let ca_from_chain = X509::from_der(&chain[1]).expect("ca der");
    assert_eq!(cn_of(&ca_from_chain), "UA3F Generated Root CA");
}

#[test]
fn cert_manager_caches_certificates() {
    let ca = Arc::new(Ca::generate().expect("generate CA"));
    let manager = CertManager::new(ca);

    let first = manager
        .get_certificate_for_host("example.com")
        .expect("first");
    let second = manager
        .get_certificate_for_host("example.com")
        .expect("second");
    assert!(
        Arc::ptr_eq(&first, &second),
        "cached certificate should be reused"
    );

    let other = manager
        .get_certificate_for_host("other.com")
        .expect("other");
    assert!(!Arc::ptr_eq(&first, &other));
}

#[test]
fn cert_manager_supports_ip_san() {
    let ca = Arc::new(Ca::generate().expect("generate CA"));
    let manager = CertManager::new(ca);

    let chain = futures_lite_block_on(fetch_chain(&manager, "192.168.1.1"));
    let leaf = X509::from_der(&chain[0]).expect("leaf der");
    assert_eq!(ip_names(&leaf), vec![vec![192, 168, 1, 1]]);
    assert!(dns_names(&leaf).is_empty());
}

#[test]
fn cert_pem_is_valid() {
    let ca = Ca::generate().expect("generate CA");
    let pem = ca.cert_pem().expect("cert pem");
    let text = String::from_utf8(pem).expect("utf8 pem");
    assert!(text.starts_with("-----BEGIN CERTIFICATE-----"));
    assert!(text.trim_end().ends_with("-----END CERTIFICATE-----"));
}

#[test]
fn encode_decode_p12_roundtrip() {
    let ca = Ca::generate().expect("generate CA");
    let encoded = ca.encode_p12("secret-pass").expect("encode p12");
    assert!(!encoded.is_empty());

    // Valid base64.
    base64::engine::general_purpose::STANDARD
        .decode(&encoded)
        .expect("p12 base64");

    let decoded = Ca::decode_p12(&encoded, "secret-pass").expect("decode p12");
    assert_eq!(
        decoded.cert_der().expect("der"),
        ca.cert_der().expect("der"),
        "decoded CA certificate should match"
    );
}

#[test]
fn decode_p12_ignores_crlf_like_go_base64() {
    let ca = Ca::generate().expect("generate CA");
    let encoded = ca.encode_p12("secret-pass").expect("encode p12");
    // Go's base64.StdEncoding ignores CR/LF; wrap the payload at 64 columns.
    let wrapped = encoded
        .as_bytes()
        .chunks(64)
        .map(|chunk| std::str::from_utf8(chunk).expect("ascii"))
        .collect::<Vec<_>>()
        .join("\r\n");

    let decoded = Ca::decode_p12(&wrapped, "secret-pass").expect("decode p12");
    assert_eq!(
        decoded.cert_der().expect("der"),
        ca.cert_der().expect("der"),
        "decoded CA certificate should match"
    );
}

#[test]
fn decode_p12_rejects_wrong_passphrase() {
    let ca = Ca::generate().expect("generate CA");
    let encoded = ca.encode_p12("right-pass").expect("encode p12");
    assert!(Ca::decode_p12(&encoded, "wrong-pass").is_err());
}

#[test]
fn load_ca_requires_pkcs12() {
    assert!(Ca::load("", "pass").is_err());
}

// ---------------------------------------------------------------------------
// Hostname filter / MiddleMan
// ---------------------------------------------------------------------------

#[test]
fn middle_man_disabled_returns_none() {
    let config = Config::default();
    assert!(!config.mitm.enabled);
    assert!(MiddleMan::new(&config).expect("new middle man").is_none());
}

#[test]
fn middle_man_enabled_loads_ca() {
    let ca = Ca::generate().expect("generate CA");
    let config = test_config(&ca, "example.com", true);
    let middle_man = MiddleMan::new(&config)
        .expect("middle man")
        .expect("enabled");
    assert!(middle_man.insecure_skip_verify);
    assert!(middle_man.hostname_filter.allow("example.com", "443"));
    assert!(!middle_man.hostname_filter.allow("other.com", "443"));
}

#[tokio::test]
async fn handle_tls_skips_hosts_outside_the_filter() {
    let ca = Ca::generate().expect("generate CA");
    let config = test_config(&ca, "example.com", true);
    let middle_man = MiddleMan::new(&config)
        .expect("middle man")
        .expect("enabled");

    let (client_side, l_side) = tokio::io::duplex(1024);
    let (r_side, server_side) = tokio::io::duplex(1024);
    let outcome = middle_man
        .handle_tls(
            Box::new(TestStream(l_side)),
            Vec::new(),
            Box::new(TestStream(r_side)),
            "other.com",
            "443",
        )
        .await
        .expect("handle tls");

    match outcome {
        MitmOutcome::Skipped { l_conn, r_conn } => {
            drop(l_conn);
            drop(r_conn);
        }
        MitmOutcome::Intercepted { .. } => panic!("expected skipped outcome"),
    }
    drop(client_side);
    drop(server_side);
}

#[tokio::test]
async fn handle_tls_intercepts_and_forwards_plaintext() {
    let ca = Arc::new(Ca::generate().expect("generate CA"));
    let config = test_config(&ca, "example.com", true);
    let middle_man = MiddleMan::new(&config)
        .expect("middle man")
        .expect("enabled");

    // Upstream TLS server presenting a leaf certificate signed by the CA.
    let upstream_manager = CertManager::new(ca.clone());
    let upstream_acceptor = TlsAcceptor::from(
        upstream_manager
            .get_certificate_for_host("example.com")
            .expect("leaf"),
    );

    let (client_app, middle_client) = tokio::io::duplex(256 * 1024);
    let (middle_server, upstream_app) = tokio::io::duplex(256 * 1024);

    let upstream = tokio::spawn(async move {
        let mut tls = upstream_acceptor
            .accept(TestStream(upstream_app))
            .await
            .expect("upstream accept");
        let mut buffer = vec![0u8; 4096];
        let read = tls.read(&mut buffer).await.expect("read request");
        assert!(String::from_utf8_lossy(&buffer[..read]).contains("GET / HTTP/1.1"));
        tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .await
            .expect("write response");
        tls.shutdown().await.ok();
    });

    // Client trusting the generated CA.
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(ca.cert_der().expect("ca der")))
        .expect("add root");
    let client_config = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(client_config));

    let client = tokio::spawn(async move {
        let server_name = ServerName::try_from("example.com".to_string()).expect("server name");
        let mut tls = connector
            .connect(server_name, TestStream(client_app))
            .await
            .expect("client connect");
        tls.write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
            .await
            .expect("write request");
        let mut response = Vec::new();
        let mut buffer = [0u8; 1024];
        loop {
            match tls.read(&mut buffer).await {
                Ok(0) => break,
                Ok(read) => {
                    response.extend_from_slice(&buffer[..read]);
                    if response.windows(6).any(|window| window == b"\r\n\r\nok") {
                        break;
                    }
                }
                Err(error) => panic!("client read error: {error}"),
            }
        }
        tls.shutdown().await.ok();
        response
    });

    let outcome = middle_man
        .handle_tls(
            Box::new(TestStream(middle_client)),
            Vec::new(),
            Box::new(TestStream(middle_server)),
            "example.com",
            "443",
        )
        .await
        .expect("handle tls");

    let (l_conn, r_conn) = match outcome {
        MitmOutcome::Intercepted { l_conn, r_conn } => (l_conn, r_conn),
        MitmOutcome::Skipped { .. } => panic!("expected intercepted outcome"),
    };

    let mut l_conn = Box::into_pin(l_conn);
    let mut r_conn = Box::into_pin(r_conn);
    // The peers in this test close their TLS sessions abruptly, which the
    // upstream side reports as an unexpected EOF; the forwarding itself is
    // what this test asserts.
    if let Err(error) = tokio::io::copy_bidirectional(&mut l_conn, &mut r_conn).await {
        // Peers close their TLS sessions abruptly in this test; either side
        // may observe EOF or a broken pipe. The forwarded payload is what
        // the assertions below check.
        assert!(
            matches!(
                error.kind(),
                io::ErrorKind::UnexpectedEof
                    | io::ErrorKind::BrokenPipe
                    | io::ErrorKind::ConnectionReset
            ),
            "unexpected copy error: {error}"
        );
    }

    let response = client.await.expect("client task");
    upstream.await.expect("upstream task");
    let text = String::from_utf8_lossy(&response);
    assert!(
        text.contains("HTTP/1.1 200 OK"),
        "unexpected response: {text}"
    );
}

// A tiny block_on for sync tests that need to await.
fn futures_lite_block_on<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime")
        .block_on(future)
}

// Silence unused-import warnings for AsyncWriteExt used in async tests.
#[allow(dead_code)]
fn _assert_traits() {
    fn _is_conn_stream<T: ConnStream>() {}
    _is_conn_stream::<TestStream>();
    let _ = HostnameFilter::new("*");
}

#[test]
fn match_domain_uses_go_path_match_grammar() {
    use ua3f_mitm::mitm::match_domain;

    assert!(match_domain("*.example.com", "foo.example.com"));
    assert!(match_domain("*.example.com", "a.b.example.com"));
    assert!(!match_domain("*.example.com", "example.com"));
    assert!(match_domain("api-?.example.com", "api-a.example.com"));
    assert!(!match_domain("api-?.example.com", "api-ab.example.com"));
    assert!(match_domain("[ab].example.com", "a.example.com"));

    // Go's path.Match reports ErrBadPattern for these classes; matchDomain
    // then falls back to exact, case-insensitive string equality.
    for pattern in ["[a-]", "[]]", "[a-b-c]"] {
        assert!(!match_domain(pattern, "a"), "{pattern} must not glob-match");
        assert!(!match_domain(pattern, "-"), "{pattern} must not glob-match");
        assert!(match_domain(pattern, pattern), "{pattern} must exact-match");
    }
    assert!(!match_domain("[z-a]", "m"));
    // A reversed range is a valid (never-matching) Go pattern, not a syntax
    // error, so there is no exact-match fallback.
    assert!(!match_domain("[z-a]", "[z-a]"));
}

#[test]
fn encoded_p12_has_no_friendly_name() {
    let ca = Ca::generate().expect("generate CA");
    let encoded = ca.encode_p12("secret-pass").expect("encode p12");
    let der = base64::engine::general_purpose::STANDARD
        .decode(&encoded)
        .expect("p12 base64");
    // `friendlyName` is a BMPString; `UA3F` would appear as UTF-16BE.
    let friendly_name = [0x00, b'U', 0x00, b'A', 0x00, b'3', 0x00, b'F'];
    assert!(
        !der.windows(friendly_name.len())
            .any(|window| window == friendly_name),
        "Go's pkcs12.Modern encoder writes no friendlyName"
    );
}
