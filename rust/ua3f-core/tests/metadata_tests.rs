//! Port of `internal/common/metadata_test.go`.

use std::sync::Arc;

use http::{HeaderValue, Method, StatusCode};
use ua3f_core::common::connlink::ConnLink;
use ua3f_core::common::metadata::HttpResponse;
use ua3f_core::common::wire::{self, Ipv4Header, TcpHeader};
use ua3f_core::common::{decode_body, encode_body, HttpRequest, Metadata, NfAttribute, Packet};
use ua3f_core::sniff::Protocol;

fn request(uri: &str, host: &str) -> HttpRequest {
    let mut request = HttpRequest::new(Method::GET, uri.parse().unwrap());
    request.host = host.to_string();
    request
}

fn metadata_with_request(uri: &str, host: &str) -> Metadata {
    let mut metadata = Metadata::new();
    metadata.update_request(request(uri, host));
    metadata
}

fn conn_link() -> ConnLink {
    let mut link = ConnLink::new();
    link.l_addr = "10.0.0.9:1111".to_string();
    link.r_addr = "1.2.3.4:8080".to_string();
    link
}

fn packet_bytes() -> Vec<u8> {
    wire::encode_ip_tcp(
        Some(&Ipv4Header {
            version: 4,
            ihl: 5,
            tos: 0,
            total_length: 0,
            identification: 1,
            flags_fragment: 0x4000,
            ttl: 64,
            protocol: wire::PROTO_TCP,
            checksum: 0,
            src: "10.0.0.1".parse().unwrap(),
            dst: "10.0.0.2".parse().unwrap(),
            options: Vec::new(),
        }),
        None,
        &TcpHeader {
            src_port: 12345,
            dst_port: 443,
            seq: 1,
            ack: 0,
            data_offset: 5,
            ns: false,
            flags: TcpHeader::ACK,
            window: 65535,
            checksum: 0,
            urgent: 0,
            options: Vec::new(),
        },
        b"",
    )
    .unwrap()
}

#[test]
fn test_metadata_defaults() {
    let mut metadata = Metadata::new();
    assert_eq!(metadata.src_addr(), "");
    assert_eq!(metadata.dest_addr(), "");
    assert_eq!(metadata.dest_port(), "");
    assert_eq!(metadata.host(), "");
    assert_eq!(metadata.url(), "");
    assert_eq!(metadata.user_agent(), "");
}

#[test]
fn test_metadata_http_request() {
    let mut metadata = metadata_with_request("http://example.com/path?q=1", "example.com");
    assert_eq!(metadata.dest_port(), "80");
    assert_eq!(metadata.dest_addr(), "example.com:80");
    assert_eq!(metadata.host(), "example.com");
    assert_eq!(metadata.url(), "http://example.com/path?q=1");
    assert_eq!(metadata.user_agent(), "");
    assert_eq!(metadata.request_uri_for_test(), "/path?q=1");
}

#[test]
fn test_metadata_https_request() {
    let mut request = request("https://example.com/", "example.com");
    request.tls = true;
    let mut metadata = Metadata::new();
    metadata.update_request(request);

    assert_eq!(metadata.dest_port(), "443");
    assert_eq!(metadata.url(), "https://example.com/");
}

#[test]
fn test_metadata_explicit_port() {
    let metadata = metadata_with_request("http://example.com:8080/x", "example.com:8080");
    // Go's `Metadata.DestPort` returns "" when the URL has an explicit port.
    assert_eq!(metadata.dest_port(), "");
    assert_eq!(metadata.dest_addr(), "example.com:8080");
    assert_eq!(metadata.host(), "example.com");
}

#[test]
fn test_metadata_dest_port_conn_link_wins_even_when_empty() {
    let mut link = conn_link();
    // RPort is derived from the remote socket address, not `r_addr`.
    link.r_remote = None;
    let mut metadata = metadata_with_request("http://example.com:8080/x", "example.com:8080");
    metadata.conn_link = Some(Arc::new(link));
    assert_eq!(metadata.dest_port(), "");

    let mut link = conn_link();
    link.r_remote = Some("1.2.3.4:8443".parse().unwrap());
    metadata.conn_link = Some(Arc::new(link));
    assert_eq!(metadata.dest_port(), "8443");
}

#[test]
fn test_metadata_dest_addr_from_conn_link() {
    let mut metadata = Metadata::new();
    metadata.update_request(request("http://example.com/", ""));
    metadata.conn_link = Some(Arc::new(conn_link()));

    assert_eq!(metadata.dest_addr(), "1.2.3.4:8080");
    assert_eq!(metadata.src_addr(), "10.0.0.9:1111");
}

#[test]
fn test_metadata_url_uses_conn_link_protocol() {
    let link = conn_link();
    link.set_protocol(Protocol::Https);
    let mut metadata = metadata_with_request("http://example.com/path", "example.com");
    metadata.conn_link = Some(Arc::new(link));

    assert_eq!(metadata.url(), "https://example.com/path");
}

#[test]
fn test_metadata_src_addr_precedence() {
    let mut metadata = metadata_with_request("http://example.com/", "example.com");
    metadata.request.as_mut().unwrap().remote_addr = "127.0.0.1:5555".to_string();
    assert_eq!(metadata.src_addr(), "127.0.0.1:5555");

    metadata.conn_link = Some(Arc::new(conn_link()));
    assert_eq!(metadata.src_addr(), "10.0.0.9:1111");

    let mut packet_metadata = Metadata::new();
    packet_metadata.packet = Some(Box::new(
        Packet::new(NfAttribute::new(packet_bytes())).unwrap(),
    ));
    assert_eq!(packet_metadata.src_addr(), "10.0.0.1:12345");
}

#[test]
fn test_metadata_packet_dest_addr() {
    let mut metadata = Metadata::new();
    metadata.packet = Some(Box::new(
        Packet::new(NfAttribute::new(packet_bytes())).unwrap(),
    ));
    assert_eq!(metadata.dest_addr(), "10.0.0.2:443");
}

#[test]
fn test_metadata_user_agent() {
    let mut metadata = metadata_with_request("http://example.com/", "example.com");
    let request = metadata.request.as_mut().unwrap();
    request
        .headers
        .insert(http::header::USER_AGENT, HeaderValue::from_static("curl/8"));
    assert_eq!(metadata.user_agent(), "curl/8");

    let mut missing = metadata_with_request("http://example.com/", "example.com");
    assert_eq!(missing.user_agent(), "");
    assert!(missing
        .request
        .as_ref()
        .unwrap()
        .headers
        .contains_key(http::header::USER_AGENT));
}

#[test]
fn test_metadata_request_body_gzip_roundtrip() {
    let mut metadata = metadata_with_request("http://example.com/", "example.com");
    let encoded = encode_body(b"hello world", "gzip").unwrap();
    {
        let request = metadata.request.as_mut().unwrap();
        request.body = Some(encoded.clone());
        request.headers.insert(
            http::header::CONTENT_ENCODING,
            HeaderValue::from_static("gzip"),
        );
    }

    assert_eq!(metadata.request_body(false).unwrap(), encoded);
    assert_eq!(metadata.request_body(true).unwrap(), b"hello world");

    metadata.update_request_body(b"bye".to_vec(), true);
    assert_eq!(metadata.request_body(true).unwrap(), b"bye");

    let request = metadata.request.as_ref().unwrap();
    let encoded_len = request.body.as_ref().unwrap().len();
    assert_eq!(
        request
            .headers
            .get(http::header::CONTENT_LENGTH)
            .unwrap()
            .to_str()
            .unwrap(),
        encoded_len.to_string()
    );
    assert!(!request
        .headers
        .contains_key(http::header::TRANSFER_ENCODING));
}

#[test]
fn test_metadata_request_body_identity() {
    let mut metadata = metadata_with_request("http://example.com/", "example.com");
    metadata.request.as_mut().unwrap().body = Some(b"plain".to_vec());
    assert_eq!(metadata.request_body(true).unwrap(), b"plain");

    metadata.update_request_body(b"new".to_vec(), false);
    assert_eq!(metadata.request_body(false).unwrap(), b"new");
}

#[test]
fn test_metadata_response_body_gzip_roundtrip() {
    let mut metadata = Metadata::new();
    let mut response = HttpResponse::new(StatusCode::OK);
    response.body = Some(encode_body(b"response", "gzip").unwrap());
    response.headers.insert(
        http::header::CONTENT_ENCODING,
        HeaderValue::from_static("gzip"),
    );
    metadata.update_response(response);

    assert_eq!(metadata.response_body(true).unwrap(), b"response");
    metadata.update_response_body(b"changed".to_vec(), true);
    assert_eq!(metadata.response_body(true).unwrap(), b"changed");
}

#[test]
fn test_decode_body_variants() {
    assert_eq!(decode_body(b"plain", "").unwrap(), b"plain");
    assert_eq!(decode_body(b"plain", "identity").unwrap(), b"plain");
    assert_eq!(decode_body(b"plain", "br").unwrap(), b"plain");

    let gzipped = encode_body(b"payload", "gzip").unwrap();
    assert_eq!(decode_body(&gzipped, "gzip").unwrap(), b"payload");
    assert_eq!(encode_body(b"payload", "unknown").unwrap(), b"payload");
}

#[test]
fn test_decode_body_gzip_concatenated_members() {
    let mut encoded = encode_body(b"first", "gzip").unwrap();
    encoded.extend_from_slice(&encode_body(b"second", "gzip").unwrap());

    assert_eq!(decode_body(&encoded, "gzip").unwrap(), b"firstsecond");
}

#[test]
fn test_metadata_log_fields() {
    let mut metadata = metadata_with_request("http://example.com/path", "example.com");
    metadata.request.as_mut().unwrap().remote_addr = "10.0.0.9:1111".to_string();

    let fields = metadata.log_fields();
    assert_eq!(fields.len(), 4);
    assert_eq!(fields[0].0, "src_addr");
    assert_eq!(fields[0].1, "10.0.0.9:1111");
    assert_eq!(fields[1].0, "dest_addr");
    assert_eq!(fields[1].1, "example.com:80");
    assert_eq!(fields[2].0, "host");
    assert_eq!(fields[2].1, "example.com");
    assert_eq!(fields[3].0, "user_agent");
    assert_eq!(fields[3].1, "");
}

#[test]
fn test_metadata_host_without_port() {
    let metadata = metadata_with_request("http://example.com/", "example.com");
    assert_eq!(metadata.host(), "example.com");
}

trait RequestUriForTest {
    fn request_uri_for_test(&self) -> String;
}

impl RequestUriForTest for Metadata {
    fn request_uri_for_test(&self) -> String {
        self.request
            .as_ref()
            .map(|request| request.request_uri())
            .unwrap_or_default()
    }
}
