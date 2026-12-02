//! Port of `internal/sniff/clienthello_test.go` and `internal/sniff/http_test.go`,
//! plus coverage for the TLS/SSH/WebSocket/protocol sniffers.

use ua3f_core::sniff::{
    begin_with_http_method, sniff_http_fast, sniff_http_request, sniff_http_response, sniff_protocol,
    sniff_ssh, sniff_tls, sniff_tls_client_hello, sniff_websocket, PeekEof, Protocol,
};

/// Builds a minimal TLS ClientHello with the given SNI, port of the Go test helper.
fn build_client_hello(sni: &str) -> Vec<u8> {
    let sni_bytes = sni.as_bytes();

    // Server name list entry: type(1) + length(2) + name.
    let mut sni_entry = Vec::with_capacity(3 + sni_bytes.len());
    sni_entry.push(0x00);
    sni_entry.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
    sni_entry.extend_from_slice(sni_bytes);

    // Server name list: length(2) + entries.
    let mut sni_list = Vec::with_capacity(2 + sni_entry.len());
    sni_list.extend_from_slice(&(sni_entry.len() as u16).to_be_bytes());
    sni_list.extend_from_slice(&sni_entry);

    // SNI extension: type(2) + length(2) + data.
    let mut sni_ext = Vec::with_capacity(4 + sni_list.len());
    sni_ext.extend_from_slice(&[0x00, 0x00]);
    sni_ext.extend_from_slice(&(sni_list.len() as u16).to_be_bytes());
    sni_ext.extend_from_slice(&sni_list);

    // Extensions: length(2) + extensions.
    let mut extensions = Vec::with_capacity(2 + sni_ext.len());
    extensions.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
    extensions.extend_from_slice(&sni_ext);

    // ClientHello body.
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2
    body.extend_from_slice(&[0x00; 32]); // Random
    body.push(0x00); // Session ID length
    body.extend_from_slice(&[0x00, 0x02]); // Cipher suites length
    body.extend_from_slice(&[0x00, 0x2f]); // TLS_RSA_WITH_AES_128_CBC_SHA
    body.push(0x01); // Compression methods length
    body.push(0x00); // null compression
    body.extend_from_slice(&extensions);

    // Handshake: type(1) + length(3) + body.
    let mut handshake = Vec::with_capacity(4 + body.len());
    handshake.push(0x01); // ClientHello
    let hs_len = body.len();
    handshake.extend_from_slice(&[(hs_len >> 16) as u8, (hs_len >> 8) as u8, hs_len as u8]);
    handshake.extend_from_slice(&body);

    // TLS record: type(1) + version(2) + length(2) + handshake.
    let mut record = Vec::with_capacity(5 + handshake.len());
    record.extend_from_slice(&[0x16, 0x03, 0x01]);
    let rec_len = handshake.len();
    record.extend_from_slice(&[(rec_len >> 8) as u8, rec_len as u8]);
    record.extend_from_slice(&handshake);
    record
}

#[test]
fn test_sniff_tls_client_hello_with_sni() {
    let data = build_client_hello("example.com");
    let info = sniff_tls_client_hello(&data)
        .expect("sniff should not error")
        .expect("expected TLSInfo, got None");
    assert_eq!(info.server_name, "example.com");
}

#[test]
fn test_sniff_tls_client_hello_long_sni() {
    let sni = "very-long-subdomain.deeply.nested.example.org";
    let data = build_client_hello(sni);
    let info = sniff_tls_client_hello(&data)
        .expect("sniff should not error")
        .expect("expected TLSInfo, got None");
    assert_eq!(info.server_name, sni);
}

#[test]
fn test_sniff_tls_client_hello_non_tls() {
    let data = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
    let info = sniff_tls_client_hello(data).expect("unexpected error");
    assert!(info.is_none(), "expected None for non-TLS data, got {info:?}");
}

#[test]
fn test_sniff_tls_client_hello_no_sni() {
    // ClientHello with no extensions at all.
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&[0x00; 32]);
    body.push(0x00);
    body.extend_from_slice(&[0x00, 0x02]);
    body.extend_from_slice(&[0x00, 0x2f]);
    body.push(0x01);
    body.push(0x00);

    let mut handshake = Vec::new();
    handshake.push(0x01);
    let hs_len = body.len();
    handshake.extend_from_slice(&[(hs_len >> 16) as u8, (hs_len >> 8) as u8, hs_len as u8]);
    handshake.extend_from_slice(&body);

    let mut record = Vec::new();
    record.extend_from_slice(&[0x16, 0x03, 0x01]);
    let rec_len = handshake.len();
    record.extend_from_slice(&[(rec_len >> 8) as u8, rec_len as u8]);
    record.extend_from_slice(&handshake);

    let info = sniff_tls_client_hello(&record)
        .expect("unexpected error")
        .expect("expected TLSInfo (even without SNI), got None");
    assert_eq!(info.server_name, "");
}

#[test]
fn test_sniff_tls_client_hello_short_buffer() {
    assert_eq!(sniff_tls_client_hello(b"\x16\x03"), Err(PeekEof));
}

#[test]
fn test_begin_with_http_method() {
    let cases: &[(&str, &[u8], bool, bool)] = &[
        ("GET method", b"GET /index.html HTTP/1.1\r\n", true, false),
        ("POST method", b"POST /submit HTTP/1.1\r\n", true, false),
        ("HEAD method", b"HEAD /abc HTTP/1.0\r\n", true, false),
        ("PUT method", b"PUT /resource HTTP/1.1\r\n", true, false),
        ("PATCH method", b"PATCH /item HTTP/1.1\r\n", true, false),
        ("OPTIONS method", b"OPTIONS * HTTP/1.1\r\n", true, false),
        ("TRACE method", b"TRACE / HTTP/1.1\r\n", true, false),
        ("CONNECT method", b"CONNECT example.com:443 HTTP/1.1\r\n", true, false),
        ("DELETE method", b"DELETE /resource HTTP/1.1\r\n", true, false),
        ("exact CONNECT", b"CONNECT", true, false),
        ("lowercase method", b"get /index.html HTTP/1.1\r\n", false, false),
        ("non-http prefix", b"HELLO WORLD", false, false),
        ("empty input", b"", false, true),
        ("short incomplete input", b"GE", false, true),
    ];

    for (name, input, want_match, want_err) in cases {
        let result = begin_with_http_method(input);
        if *want_err {
            assert!(result.is_err(), "{name}: expected error, got {result:?}");
            continue;
        }
        let matched = result.expect(name);
        assert_eq!(matched, *want_match, "{name}");
    }
}

#[test]
fn test_sniff_http_request() {
    let cases: &[(&str, &[u8], bool)] = &[
        (
            "valid GET",
            b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
            true,
        ),
        (
            "valid POST with body",
            b"POST /api/data HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\n\r\nhello",
            true,
        ),
        ("incomplete request", b"GET /", true),
        ("SSH", b"SSH-2.0-OpenSSH_8.9\r\n", false),
        ("HTTP/2", b"GET / HTTP/2.0\r\n", false),
        ("lowercase", b"get / HTTP/1.1\r\n", false),
    ];

    for (name, input, want) in cases {
        let result = sniff_http_request(input);
        let got = result.unwrap_or(false);
        assert_eq!(got, *want, "{name}");
    }

    assert_eq!(sniff_http_request(b""), Err(PeekEof));
}

#[test]
fn test_sniff_http_response() {
    assert_eq!(sniff_http_response(b"HTTP/1.1 200 OK\r\n\r\n"), Ok(true));
    assert_eq!(sniff_http_response(b"HTTP/1.0 404 Not Found\r\n\r\n"), Ok(true));
    assert_eq!(sniff_http_response(b"HTTP/2 200 OK\r\n\r\n"), Ok(false));
    assert_eq!(sniff_http_response(b"SSH-2.0-OpenSSH\r\n"), Ok(false));
    // The Go implementation only peeks 6 bytes and checks the "HTTP/1" prefix,
    // so a bare "HTTP/1." counts as a response line.
    assert_eq!(sniff_http_response(b"HTTP/1."), Ok(true));
    assert_eq!(sniff_http_response(b"HTTP/"), Err(PeekEof));
}

#[test]
fn test_sniff_http_fast() {
    // Fast sniffing only recognizes request methods (port of SniffHTTPFast).
    assert_eq!(sniff_http_fast(b"GET / HTTP/1.1\r\n"), Ok(true));
    assert_eq!(sniff_http_fast(b"POST /submit HTTP/1.1\r\n"), Ok(true));
    assert_eq!(sniff_http_fast(b"HTTP/1.1 200 OK\r\n"), Ok(false));
    assert_eq!(sniff_http_fast(b"HTTP/1."), Ok(false));
    assert_eq!(sniff_http_fast(b"HT"), Err(PeekEof));
}

#[test]
fn test_sniff_tls() {
    assert_eq!(sniff_tls(&[0x16, 0x03, 0x01]), Ok(true));
    assert_eq!(sniff_tls(&[0x16, 0x03, 0x04]), Ok(true));
    assert_eq!(sniff_tls(&[0x16, 0x02, 0x01]), Ok(false));
    assert_eq!(sniff_tls(&[0x16, 0x04, 0x01]), Ok(false));
    assert_eq!(sniff_tls(&[0x15, 0x03, 0x01]), Ok(false));
    assert_eq!(sniff_tls(&[0x17, 0x03, 0x01]), Ok(false));
    assert_eq!(sniff_tls(&[0x16, 0x03]), Err(PeekEof));
}

#[test]
fn test_sniff_ssh() {
    assert_eq!(sniff_ssh(b"SSH-2.0-OpenSSH_8.9"), Ok(true));
    assert_eq!(sniff_ssh(b"SSH-1.99"), Ok(true));
    assert_eq!(sniff_ssh(b"GET / HTTP/1.1\r\n"), Ok(false));
    assert_eq!(sniff_ssh(b"SSHX"), Ok(false));
    assert_eq!(sniff_ssh(b"SSH"), Err(PeekEof));
}

#[test]
fn test_sniff_websocket() {
    assert_eq!(sniff_websocket(&[0x81, 0x85]), Ok(true));
    assert_eq!(sniff_websocket(&[0x81, 0x05]), Ok(false));
    assert_eq!(sniff_websocket(&[0x11, 0x85]), Ok(false));
    assert_eq!(sniff_websocket(&[0x8B, 0x85]), Ok(false));
    assert_eq!(sniff_websocket(&[0x81]), Err(PeekEof));
}

#[test]
fn test_sniff_protocol() {
    let tls = build_client_hello("example.com");
    assert_eq!(sniff_protocol(&tls), Protocol::Tls);

    assert_eq!(
        sniff_protocol(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"),
        Protocol::Http
    );
    assert_eq!(sniff_protocol(b"SSH-2.0-OpenSSH_8.9\r\n"), Protocol::Ssh);
    assert_eq!(sniff_protocol(b"\x81\x85"), Protocol::Tcp);
    assert_eq!(sniff_protocol(b"random tcp bytes"), Protocol::Tcp);
    assert_eq!(sniff_protocol(b""), Protocol::Tcp);
}

#[test]
fn test_protocol_display() {
    assert_eq!(Protocol::Tcp.as_str(), "TCP");
    assert_eq!(Protocol::Http.as_str(), "HTTP");
    assert_eq!(Protocol::Https.as_str(), "HTTPS");
    assert_eq!(Protocol::Tls.as_str(), "TLS");
    assert_eq!(Protocol::WebSocket.as_str(), "WebSocket");
    assert_eq!(Protocol::Ssh.as_str(), "SSH");
    assert_eq!(Protocol::Tls.to_string(), "TLS");
}
