//! Tests for the HTTP/1.1 message layer.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use http::{Method, StatusCode, Version};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use ua3f_core::common::http1::{
    read_request, read_request_head, read_response, read_response_head, serialize_request,
    serialize_request_head, serialize_response, serialize_response_head,
    serialize_response_with_framing, write_request, write_response, BodyFraming, Http1Error,
    Http1Reader, ResponseFraming,
};
use ua3f_core::common::HttpResponse;
use ua3f_core::common::Metadata;

// ---------------------------------------------------------------------------
// In-memory helpers
// ---------------------------------------------------------------------------

struct BytesReader {
    data: Vec<u8>,
    pos: usize,
}

impl BytesReader {
    fn new(data: &[u8]) -> Self {
        Self {
            data: data.to_vec(),
            pos: 0,
        }
    }
}

impl AsyncRead for BytesReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let remaining = &self.data[self.pos..];
        let take = remaining.len().min(buf.remaining());
        buf.put_slice(&remaining[..take]);
        self.pos += take;
        Poll::Ready(Ok(()))
    }
}

#[derive(Default)]
struct VecWriter(Vec<u8>);

impl AsyncWrite for VecWriter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.0.extend_from_slice(buf);
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

fn reader(data: &[u8]) -> Http1Reader<BytesReader> {
    Http1Reader::new(BytesReader::new(data))
}

// ---------------------------------------------------------------------------
// Requests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn read_request_simple() {
    let raw = b"GET /path?q=1 HTTP/1.1\r\nHost: example.com\r\nUser-Agent: test-agent\r\nAccept: */*\r\n\r\n";
    let mut reader = reader(raw);
    let request = read_request(&mut reader)
        .await
        .expect("read")
        .expect("request");

    assert_eq!(request.method, Method::GET);
    assert_eq!(request.request_uri(), "/path?q=1");
    assert_eq!(request.version, Version::HTTP_11);
    assert_eq!(request.host, "example.com");
    assert_eq!(request.headers.get("user-agent").unwrap(), "test-agent");
    assert!(
        request.headers.get("host").is_none(),
        "Host header moves to host field"
    );
    assert!(request.body.is_none());
}

#[tokio::test]
async fn read_request_with_content_length_body() {
    let raw = b"POST /submit HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\n\r\nhello";
    let mut reader = reader(raw);
    let request = read_request(&mut reader)
        .await
        .expect("read")
        .expect("request");
    assert_eq!(request.method, Method::POST);
    assert_eq!(request.body.as_deref(), Some(b"hello".as_slice()));
}

#[tokio::test]
async fn read_request_accepts_lf_and_mixed_line_endings() {
    let cases: [&[u8]; 4] = [
        b"POST /x HTTP/1.1\nHost: example.com\nContent-Length: 5\n\nhello",
        b"POST /x HTTP/1.1\r\nHost: example.com\nContent-Length: 5\r\n\nhello",
        b"POST /x HTTP/1.1\nHost: example.com\r\nContent-Length: 5\n\r\nhello",
        b"POST /x HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\n\r\nhello",
    ];
    for raw in cases {
        let mut reader = reader(raw);
        let request = read_request(&mut reader)
            .await
            .expect("read")
            .expect("request");
        assert_eq!(request.method, Method::POST);
        assert_eq!(request.request_uri(), "/x");
        assert_eq!(request.host, "example.com");
        assert_eq!(request.body.as_deref(), Some(b"hello".as_slice()));
    }
}

#[tokio::test]
async fn read_request_with_chunked_body() {
    let raw = b"POST /submit HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
    let mut reader = reader(raw);
    let request = read_request(&mut reader)
        .await
        .expect("read")
        .expect("request");
    assert_eq!(request.body.as_deref(), Some(b"hello world".as_slice()));
}

#[tokio::test]
async fn read_request_absolute_form() {
    let raw = b"GET http://example.com/hello?x=1 HTTP/1.1\r\nHost: example.com\r\n\r\n";
    let mut reader = reader(raw);
    let request = read_request(&mut reader)
        .await
        .expect("read")
        .expect("request");
    assert_eq!(request.request_uri(), "/hello?x=1");
    assert_eq!(request.host, "example.com");
}

#[tokio::test]
async fn read_request_http_1_0() {
    let raw = b"GET / HTTP/1.0\r\n\r\n";
    let mut reader = reader(raw);
    let request = read_request(&mut reader)
        .await
        .expect("read")
        .expect("request");
    assert_eq!(request.version, Version::HTTP_10);
}

#[tokio::test]
async fn read_pipelined_requests() {
    let raw = b"GET /one HTTP/1.1\r\nHost: example.com\r\n\r\nGET /two HTTP/1.1\r\nHost: example.com\r\n\r\n";
    let mut reader = reader(raw);
    let first = read_request(&mut reader)
        .await
        .expect("read")
        .expect("first");
    let second = read_request(&mut reader)
        .await
        .expect("read")
        .expect("second");
    assert_eq!(first.request_uri(), "/one");
    assert_eq!(second.request_uri(), "/two");
    assert!(read_request(&mut reader).await.expect("read").is_none());
}

#[tokio::test]
async fn read_request_eof() {
    let mut reader = reader(b"");
    assert!(read_request(&mut reader).await.expect("read").is_none());
}

#[tokio::test]
async fn read_request_incomplete_head_errors() {
    let mut reader = reader(b"GET / HTTP/1.1\r\nHost: example.com\r\n");
    let error = read_request(&mut reader).await.expect_err("incomplete");
    assert!(matches!(error, Http1Error::Eof));
}

// ---------------------------------------------------------------------------
// Responses
// ---------------------------------------------------------------------------

#[tokio::test]
async fn read_response_content_length() {
    let raw = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nhello";
    let mut reader = reader(raw);
    let response = read_response(&mut reader, false).await.expect("read");
    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(response.version, Version::HTTP_11);
    assert_eq!(response.body.as_deref(), Some(b"hello".as_slice()));
}

#[tokio::test]
async fn read_response_accepts_lf_and_mixed_line_endings() {
    let cases: [&[u8]; 4] = [
        b"HTTP/1.1 200 OK\nContent-Type: text/plain\nContent-Length: 5\n\nhello",
        b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\nContent-Length: 5\r\n\nhello",
        b"HTTP/1.1 200 OK\nContent-Type: text/plain\r\nContent-Length: 5\n\r\nhello",
        b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nhello",
    ];
    for raw in cases {
        let mut reader = reader(raw);
        let response = read_response(&mut reader, false).await.expect("read");
        assert_eq!(response.status, StatusCode::OK);
        assert_eq!(response.status_text, "OK");
        assert_eq!(response.body.as_deref(), Some(b"hello".as_slice()));
    }
}

#[tokio::test]
async fn read_response_chunked() {
    let raw =
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n";
    let mut reader = reader(raw);
    let response = read_response(&mut reader, false).await.expect("read");
    assert_eq!(response.body.as_deref(), Some(b"abcde".as_slice()));
}

#[tokio::test]
async fn read_response_204_has_no_body() {
    let raw = b"HTTP/1.1 204 No Content\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    let mut reader = reader(raw);
    let no_content = read_response(&mut reader, false).await.expect("read");
    assert_eq!(no_content.status, StatusCode::NO_CONTENT);
    assert!(no_content.body.is_none());
    let ok = read_response(&mut reader, false).await.expect("read");
    assert_eq!(ok.body.as_deref(), Some(b"ok".as_slice()));
}

#[tokio::test]
async fn read_response_close_delimited() {
    let raw = b"HTTP/1.0 200 OK\r\n\r\nuntil-eof";
    let mut reader = reader(raw);
    let response = read_response(&mut reader, false).await.expect("read");
    assert_eq!(response.body.as_deref(), Some(b"until-eof".as_slice()));
}

// ---------------------------------------------------------------------------
// Writers
// ---------------------------------------------------------------------------

#[tokio::test]
async fn write_request_roundtrip() {
    let mut request = ua3f_core::common::HttpRequest::new(Method::POST, "/submit".parse().unwrap());
    request.host = "example.com".to_string();
    request
        .headers
        .insert("user-agent", "test-agent".parse().unwrap());
    request.body = Some(b"hello".to_vec());

    let mut writer = VecWriter::default();
    write_request(&mut writer, &request).await.expect("write");
    let text = String::from_utf8(writer.0.clone()).expect("utf8");

    assert!(text.starts_with("POST /submit HTTP/1.1\r\n"));
    assert!(text.contains("Host: example.com\r\n"));
    assert!(text.contains("User-Agent: test-agent\r\n"));
    assert!(text.contains("Content-Length: 5\r\n"));
    assert!(text.ends_with("\r\n\r\nhello"));

    let mut reader = reader(&writer.0);
    let parsed = read_request(&mut reader)
        .await
        .expect("read")
        .expect("request");
    assert_eq!(parsed.method, Method::POST);
    assert_eq!(parsed.request_uri(), "/submit");
    assert_eq!(parsed.host, "example.com");
    assert_eq!(parsed.headers.get("user-agent").unwrap(), "test-agent");
    assert_eq!(parsed.body.as_deref(), Some(b"hello".as_slice()));
}

#[tokio::test]
async fn write_response_roundtrip() {
    let mut response = ua3f_core::common::HttpResponse::new(StatusCode::OK);
    response
        .headers
        .insert("content-type", "text/plain".parse().unwrap());
    response.body = Some(b"hello".to_vec());

    let mut writer = VecWriter::default();
    write_response(&mut writer, &response).await.expect("write");
    let text = String::from_utf8(writer.0.clone()).expect("utf8");
    assert!(text.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(text.contains("Content-Type: text/plain\r\n"));
    assert!(text.contains("Content-Length: 5\r\n"));

    let mut reader = reader(&writer.0);
    let parsed = read_response(&mut reader, false).await.expect("read");
    assert_eq!(parsed.status, StatusCode::OK);
    assert_eq!(parsed.body.as_deref(), Some(b"hello".as_slice()));
}

#[tokio::test]
async fn write_response_without_body_gets_content_length_zero() {
    let response = ua3f_core::common::HttpResponse::new(StatusCode::OK);
    let mut writer = VecWriter::default();
    write_response(&mut writer, &response).await.expect("write");
    let text = String::from_utf8(writer.0).expect("utf8");
    assert!(text.contains("Content-Length: 0\r\n"));
}

#[tokio::test]
async fn write_response_204_has_no_content_length() {
    let response = ua3f_core::common::HttpResponse::new(StatusCode::NO_CONTENT);
    let mut writer = VecWriter::default();
    write_response(&mut writer, &response).await.expect("write");
    let text = String::from_utf8(writer.0).expect("utf8");
    assert!(!text.contains("Content-Length"));
}

#[tokio::test]
async fn peek_does_not_consume() {
    let mut reader = reader(b"GET / HTTP/1.1\r\n\r\n");
    let peeked = reader.peek(3).await.expect("peek").to_vec();
    assert!(peeked.starts_with(b"GET"), "peeked: {peeked:?}");
    assert_eq!(reader.buffered_len(), 18);
    reader.consume(3);
    assert_eq!(reader.buffered(), b" / HTTP/1.1\r\n\r\n");
}

#[tokio::test]
async fn oversized_headers_error_when_limit_is_configured() {
    let mut raw = Vec::from(&b"GET / HTTP/1.1\r\n"[..]);
    for index in 0..80000 {
        raw.extend_from_slice(format!("X-Pad-{index}: value\r\n").as_bytes());
    }
    raw.extend_from_slice(b"\r\n");
    // The base/NFQUEUE reader is unlimited like Go's `http.ReadRequest`; the
    // HTTP proxy server opts into `DefaultMaxHeaderBytes`.
    let mut reader = Http1Reader::new(BytesReader::new(&raw)).with_max_head_bytes(1024 * 1024);
    let error = read_request(&mut reader).await.expect_err("too large");
    assert!(matches!(error, Http1Error::HeadersTooLarge(_)));
}

#[tokio::test]
async fn read_request_chunked_keeps_framing_and_trailers() {
    let raw = b"POST /x HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\nTrailer: X-T\r\n\r\n5\r\nhello\r\n0\r\nX-T: v\r\n\r\n";
    let mut reader = Http1Reader::new(BytesReader::new(raw));
    let request = read_request(&mut reader)
        .await
        .expect("read")
        .expect("request");
    assert!(request.chunked);
    assert_eq!(request.body.as_deref(), Some(&b"hello"[..]));
    assert_eq!(
        request
            .trailers
            .get("x-t")
            .and_then(|value| value.to_str().ok()),
        Some("v")
    );
    let serialized = String::from_utf8_lossy(&serialize_request(&request)).to_string();
    assert!(
        serialized.contains("Transfer-Encoding: chunked"),
        "{serialized}"
    );
    assert!(serialized.contains("X-T: v"), "{serialized}");
    assert!(!serialized.contains("Content-Length"), "{serialized}");
}

#[tokio::test]
async fn read_request_absolute_form_uses_target_authority() {
    let raw = b"GET http://a.example/x HTTP/1.1\r\nHost: b.example\r\n\r\n";
    let mut reader = Http1Reader::new(BytesReader::new(raw));
    let request = read_request(&mut reader)
        .await
        .expect("read")
        .expect("request");
    assert_eq!(request.host, "a.example");
}

#[tokio::test]
async fn duplicate_host_header_is_rejected() {
    let raw = b"GET / HTTP/1.1\r\nHost: a.example\r\nHost: b.example\r\n\r\n";
    let mut reader = Http1Reader::new(BytesReader::new(raw));
    let error = read_request(&mut reader).await.expect_err("duplicate host");
    assert!(matches!(error, Http1Error::Parse(_)), "{error:?}");
}

#[tokio::test]
async fn duplicate_content_length_is_rejected() {
    let raw = b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\nhello";
    let mut reader = Http1Reader::new(BytesReader::new(raw));
    let error = read_request(&mut reader).await.expect_err("duplicate CL");
    assert!(matches!(error, Http1Error::Parse(_)), "{error:?}");
}

#[tokio::test]
async fn connect_request_serializes_authority_form() {
    let raw = b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n";
    let mut reader = Http1Reader::new(BytesReader::new(raw));
    let request = read_request(&mut reader)
        .await
        .expect("read")
        .expect("request");
    let serialized = serialize_request(&request);
    assert!(
        serialized.starts_with(b"CONNECT example.com:443 HTTP/1.1\r\n"),
        "serialized: {:?}",
        String::from_utf8_lossy(&serialized)
    );
}

#[tokio::test]
async fn oversized_content_length_is_rejected() {
    let raw = b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 999999999999\r\n\r\n";
    let mut reader = Http1Reader::new(BytesReader::new(raw));
    let error = read_request(&mut reader).await.expect_err("oversized CL");
    assert!(matches!(error, Http1Error::BodyTooLarge), "{error:?}");
}

#[tokio::test]
async fn read_response_chunked_keeps_trailers() {
    let raw =
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\nX-T: v\r\n\r\n";
    let mut reader = Http1Reader::new(BytesReader::new(raw));
    let response = read_response(&mut reader, false).await.expect("read");
    assert!(response.chunked);
    assert_eq!(response.body.as_deref(), Some(&b"ok"[..]));
    let serialized = String::from_utf8_lossy(&serialize_response(&response)).to_string();
    assert!(
        serialized.contains("Transfer-Encoding: chunked"),
        "{serialized}"
    );
    assert!(serialized.contains("X-T: v"), "{serialized}");
}

#[tokio::test]
async fn head_response_preserves_content_length() {
    let raw = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 12\r\n\r\n";
    let mut reader = Http1Reader::new(BytesReader::new(raw));
    let response = read_response(&mut reader, true).await.expect("read");
    assert!(response.body.is_none());
    let serialized = String::from_utf8_lossy(&serialize_response(&response)).to_string();
    assert!(
        serialized.contains("Content-Length: 12\r\n"),
        "{serialized}"
    );
    assert!(
        !serialized.contains("Content-Length: 0\r\n"),
        "{serialized}"
    );
}

#[tokio::test]
async fn serialized_headers_use_go_canonical_casing_and_order() {
    let raw = b"HTTP/1.1 200 OK\r\nx-zed: 1\r\nx-alpha: 2\r\nContent-Type: text/plain\r\n\r\n";
    let mut reader = Http1Reader::new(BytesReader::new(raw));
    let response = read_response(&mut reader, false).await.expect("read");
    let serialized = String::from_utf8_lossy(&serialize_response(&response)).to_string();
    let content_type = serialized
        .find("Content-Type: text/plain\r\n")
        .expect("content type");
    let x_alpha = serialized.find("X-Alpha: 2\r\n").expect("x-alpha");
    let x_zed = serialized.find("X-Zed: 1\r\n").expect("x-zed");
    assert!(content_type < x_alpha && x_alpha < x_zed, "{serialized}");
}

#[test]
fn response_framing_none_omits_content_length() {
    let mut response = HttpResponse::new(http::StatusCode::OK);
    response.body = Some(b"hello gzip".to_vec());
    let serialized = String::from_utf8_lossy(&serialize_response_with_framing(
        &response,
        ResponseFraming::None,
    ))
    .to_string();
    assert!(!serialized.contains("Content-Length"), "{serialized}");
    assert!(!serialized.contains("Transfer-Encoding"), "{serialized}");
    assert!(serialized.ends_with("\r\n\r\nhello gzip"), "{serialized}");
}

// ---------------------------------------------------------------------------
// H-02: version normalization and Connection: close
// ---------------------------------------------------------------------------

#[tokio::test]
async fn requests_are_always_serialized_as_http_1_1() {
    for (raw, expected_version) in [
        (&b"GET / HTTP/1.0\r\nHost: a\r\n\r\n"[..], Version::HTTP_10),
        (&b"GET / HTTP/1.2\r\nHost: a\r\n\r\n"[..], Version::HTTP_11),
        (&b"GET / HTTP/2.0\r\nHost: a\r\n\r\n"[..], Version::HTTP_2),
        (&b"GET / HTTP/0.9\r\nHost: a\r\n\r\n"[..], Version::HTTP_09),
    ] {
        let mut reader = Http1Reader::new(BytesReader::new(raw));
        let request = read_request(&mut reader)
            .await
            .expect("read")
            .expect("request");
        assert_eq!(request.version, expected_version);
        let serialized = String::from_utf8_lossy(&serialize_request(&request)).to_string();
        assert!(serialized.starts_with("GET / HTTP/1.1\r\n"), "{serialized}");
    }
}

#[tokio::test]
async fn http_1_0_without_keep_alive_gets_connection_close() {
    let mut reader = Http1Reader::new(BytesReader::new(b"GET / HTTP/1.0\r\nHost: a\r\n\r\n"));
    let request = read_request(&mut reader)
        .await
        .expect("read")
        .expect("request");
    assert!(request.close);
    let serialized = String::from_utf8_lossy(&serialize_request(&request)).to_string();
    assert!(serialized.contains("Connection: close\r\n"), "{serialized}");
}

#[tokio::test]
async fn http_1_0_with_keep_alive_does_not_get_connection_close() {
    let raw = b"GET / HTTP/1.0\r\nHost: a\r\nConnection: keep-alive\r\n\r\n";
    let mut reader = Http1Reader::new(BytesReader::new(raw));
    let request = read_request(&mut reader)
        .await
        .expect("read")
        .expect("request");
    assert!(!request.close);
    let serialized = String::from_utf8_lossy(&serialize_request(&request)).to_string();
    assert!(
        !serialized.contains("Connection: close\r\n"),
        "{serialized}"
    );
    assert!(
        serialized.contains("Connection: keep-alive\r\n"),
        "{serialized}"
    );
}

#[tokio::test]
async fn http_1_1_connection_close_is_tracked_and_emitted() {
    let raw = b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n";
    let mut reader = Http1Reader::new(BytesReader::new(raw));
    let request = read_request(&mut reader)
        .await
        .expect("read")
        .expect("request");
    assert!(request.close);
    let serialized = String::from_utf8_lossy(&serialize_request(&request)).to_string();
    assert_eq!(
        serialized.matches("Connection: close\r\n").count(),
        1,
        "{serialized}"
    );
}

// ---------------------------------------------------------------------------
// H-03: Go shouldSendContentLength
// ---------------------------------------------------------------------------

#[tokio::test]
async fn get_with_explicit_content_length_zero_omits_it_on_write() {
    let raw = b"GET / HTTP/1.1\r\nHost: a\r\nContent-Length: 0\r\n\r\n";
    let mut reader = Http1Reader::new(BytesReader::new(raw));
    let request = read_request(&mut reader)
        .await
        .expect("read")
        .expect("request");
    let serialized = String::from_utf8_lossy(&serialize_request(&request)).to_string();
    assert!(!serialized.contains("Content-Length"), "{serialized}");
}

#[tokio::test]
async fn bodyless_post_gets_content_length_zero() {
    let raw = b"POST / HTTP/1.1\r\nHost: a\r\n\r\n";
    let mut reader = Http1Reader::new(BytesReader::new(raw));
    let request = read_request(&mut reader)
        .await
        .expect("read")
        .expect("request");
    let serialized = String::from_utf8_lossy(&serialize_request(&request)).to_string();
    assert!(serialized.contains("Content-Length: 0\r\n"), "{serialized}");
}

#[tokio::test]
async fn explicit_post_content_length_zero_is_written_once() {
    let raw = b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 0\r\n\r\n";
    let mut reader = Http1Reader::new(BytesReader::new(raw));
    let request = read_request(&mut reader)
        .await
        .expect("read")
        .expect("request");
    let serialized = String::from_utf8_lossy(&serialize_request(&request)).to_string();
    assert_eq!(
        serialized.matches("Content-Length: 0\r\n").count(),
        1,
        "{serialized}"
    );
}

#[tokio::test]
async fn get_with_a_body_writes_its_length() {
    let mut request = ua3f_core::common::HttpRequest::new(Method::GET, "/".parse().unwrap());
    request.body = Some(b"body".to_vec());
    let serialized = String::from_utf8_lossy(&serialize_request(&request)).to_string();
    assert!(serialized.contains("Content-Length: 4\r\n"), "{serialized}");
}

// ---------------------------------------------------------------------------
// H-04/H-05: Content-Length parsing
// ---------------------------------------------------------------------------

#[tokio::test]
async fn content_length_sign_is_rejected() {
    for value in ["+2", "-1", "2x", "1 2", ""] {
        let raw = format!("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: {value}\r\n\r\nab");
        let mut reader = Http1Reader::new(BytesReader::new(raw.as_bytes()));
        let error = read_request(&mut reader).await.expect_err(value);
        assert!(matches!(error, Http1Error::Parse(_)), "{value}: {error:?}");
    }
}

#[tokio::test]
async fn content_length_allows_surrounding_whitespace() {
    let raw = b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: \t2 \r\n\r\nab";
    let mut reader = Http1Reader::new(BytesReader::new(raw));
    let request = read_request(&mut reader)
        .await
        .expect("read")
        .expect("request");
    assert_eq!(request.body.as_deref(), Some(b"ab".as_slice()));
    let serialized = String::from_utf8_lossy(&serialize_request(&request)).to_string();
    assert!(serialized.contains("Content-Length: 2\r\n"), "{serialized}");
}

#[tokio::test]
async fn duplicate_identical_content_length_is_accepted_and_collapsed() {
    let raw = b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\nab";
    let mut reader = Http1Reader::new(BytesReader::new(raw));
    let request = read_request(&mut reader)
        .await
        .expect("read")
        .expect("request");
    assert_eq!(request.body.as_deref(), Some(b"ab".as_slice()));
    assert_eq!(
        request.headers.get_all("content-length").iter().count(),
        1,
        "duplicate Content-Length should collapse to one"
    );
    let serialized = String::from_utf8_lossy(&serialize_request(&request)).to_string();
    assert_eq!(
        serialized.matches("Content-Length: 2\r\n").count(),
        1,
        "{serialized}"
    );
}

#[tokio::test]
async fn duplicate_trimmed_identical_content_length_is_accepted() {
    let raw = b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length:  2 \r\nContent-Length:\t2\r\n\r\nab";
    let mut reader = Http1Reader::new(BytesReader::new(raw));
    let request = read_request(&mut reader)
        .await
        .expect("read")
        .expect("request");
    assert_eq!(request.body.as_deref(), Some(b"ab".as_slice()));
}

// ---------------------------------------------------------------------------
// H-06/H-07/H-08: Transfer-Encoding
// ---------------------------------------------------------------------------

#[tokio::test]
async fn multiple_transfer_encoding_lines_are_rejected() {
    let raw = b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: identity\r\n\r\n0\r\n\r\n";
    let mut reader = Http1Reader::new(BytesReader::new(raw));
    let error = read_request(&mut reader).await.expect_err("multiple TE");
    assert!(
        matches!(error, Http1Error::UnsupportedTransferEncoding(_)),
        "{error:?}"
    );
}

#[tokio::test]
async fn only_exactly_chunked_transfer_encoding_is_accepted() {
    for value in [
        "gzip, chunked",
        "gzip",
        "identity",
        "chunked, gzip",
        "chunked;x",
    ] {
        let raw =
            format!("POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: {value}\r\n\r\n0\r\n\r\n");
        let mut reader = Http1Reader::new(BytesReader::new(raw.as_bytes()));
        let error = read_request(&mut reader).await.expect_err(value);
        assert!(
            matches!(error, Http1Error::UnsupportedTransferEncoding(_)),
            "{value}: {error:?}"
        );
    }
}

#[tokio::test]
async fn chunked_transfer_encoding_is_case_insensitive() {
    let raw =
        b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: ChUnKeD\r\n\r\n1\r\nx\r\n0\r\n\r\n";
    let mut reader = Http1Reader::new(BytesReader::new(raw));
    let request = read_request(&mut reader)
        .await
        .expect("read")
        .expect("request");
    assert!(request.chunked);
    assert_eq!(request.body.as_deref(), Some(b"x".as_slice()));
}

#[tokio::test]
async fn http_1_0_transfer_encoding_is_ignored() {
    let raw = b"POST / HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
    let mut reader = Http1Reader::new(BytesReader::new(raw));
    let request = read_request(&mut reader)
        .await
        .expect("read")
        .expect("request");
    assert!(!request.chunked);
    assert!(request.body.is_none());
    assert!(!request.headers.contains_key("transfer-encoding"));
    // The chunked bytes are left untouched, exactly like Go's ignored TE.
    assert!(reader.buffered().starts_with(b"5\r\nhello"));
    let serialized = String::from_utf8_lossy(&serialize_request(&request)).to_string();
    assert!(!serialized.contains("Transfer-Encoding"), "{serialized}");
    assert!(serialized.contains("Content-Length: 0\r\n"), "{serialized}");
}

// ---------------------------------------------------------------------------
// H-09/H-10: sanitized framing headers and trailers
// ---------------------------------------------------------------------------

#[tokio::test]
async fn chunked_request_headers_are_sanitized_to_match_go() {
    let raw = b"POST /x HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\nTrailer: X-T\r\n\r\n5\r\nhello\r\n0\r\nX-T: v\r\n\r\n";
    let mut reader = Http1Reader::new(BytesReader::new(raw));
    let request = read_request(&mut reader)
        .await
        .expect("read")
        .expect("request");
    assert!(request.chunked);
    assert!(!request.headers.contains_key("content-length"));
    assert!(!request.headers.contains_key("transfer-encoding"));
    assert!(!request.headers.contains_key("trailer"));
    assert_eq!(request.body.as_deref(), Some(b"hello".as_slice()));
}

#[tokio::test]
async fn chunked_response_headers_are_sanitized_to_match_go() {
    let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\nTrailer: X-T\r\n\r\n2\r\nok\r\n0\r\nX-T: v\r\n\r\n";
    let mut reader = Http1Reader::new(BytesReader::new(raw));
    let response = read_response(&mut reader, false).await.expect("read");
    assert!(response.chunked);
    assert!(!response.headers.contains_key("content-length"));
    assert!(!response.headers.contains_key("transfer-encoding"));
    assert!(!response.headers.contains_key("trailer"));
}

#[tokio::test]
async fn trailers_are_declared_and_serialized_as_one_sorted_line() {
    let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: Y-T, X-T\r\n\r\n2\r\nok\r\n0\r\nX-T: v\r\n\r\n";
    let mut reader = Http1Reader::new(BytesReader::new(raw));
    let response = read_response(&mut reader, false).await.expect("read");
    assert_eq!(
        response
            .trailers
            .get("x-t")
            .and_then(|value| value.to_str().ok()),
        Some("v")
    );
    assert_eq!(
        response
            .trailers
            .get("y-t")
            .and_then(|value| value.to_str().ok()),
        Some("")
    );
    let serialized = String::from_utf8_lossy(&serialize_response(&response)).to_string();
    assert_eq!(serialized.matches("Trailer: ").count(), 1, "{serialized}");
    assert!(serialized.contains("Trailer: X-T,Y-T\r\n"), "{serialized}");
    assert!(serialized.contains("X-T: v\r\n"), "{serialized}");
}

#[tokio::test]
async fn declared_only_trailer_is_still_serialized() {
    let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: X-T\r\n\r\n0\r\n\r\n";
    let mut reader = Http1Reader::new(BytesReader::new(raw));
    let response = read_response(&mut reader, false).await.expect("read");
    let serialized = String::from_utf8_lossy(&serialize_response(&response)).to_string();
    assert!(serialized.contains("Trailer: X-T\r\n"), "{serialized}");
    assert!(!serialized.contains("X-T: "), "{serialized}");
}

#[tokio::test]
async fn undeclared_actual_trailer_is_forwarded() {
    let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX-U: v\r\n\r\n";
    let mut reader = Http1Reader::new(BytesReader::new(raw));
    let response = read_response(&mut reader, false).await.expect("read");
    let serialized = String::from_utf8_lossy(&serialize_response(&response)).to_string();
    assert!(serialized.contains("Trailer: X-U\r\n"), "{serialized}");
    assert!(serialized.contains("X-U: v\r\n"), "{serialized}");
}

#[tokio::test]
async fn forbidden_declared_trailer_is_rejected() {
    for name in ["Content-Length", "Transfer-Encoding", "Trailer"] {
        let raw = format!(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: {name}\r\n\r\n0\r\n\r\n"
        );
        let mut reader = Http1Reader::new(BytesReader::new(raw.as_bytes()));
        let error = read_response(&mut reader, false).await.expect_err(name);
        assert!(matches!(error, Http1Error::Parse(_)), "{name}: {error:?}");
    }
}

// ---------------------------------------------------------------------------
// H-11/H-12: chunked syntax and limits
// ---------------------------------------------------------------------------

#[tokio::test]
async fn chunk_size_syntax_is_strict() {
    for size in ["+5", " 5", "0x5", "5 ;x=y", "-5"] {
        let raw = format!(
            "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n{size}\r\nhello\r\n0\r\n\r\n"
        );
        let mut reader = Http1Reader::new(BytesReader::new(raw.as_bytes()));
        let error = read_request(&mut reader).await.expect_err(size);
        assert!(
            matches!(error, Http1Error::InvalidChunked(_)),
            "{size}: {error:?}"
        );
    }
}

#[tokio::test]
async fn chunk_extension_is_accepted_and_stripped() {
    let raw = b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n5;name=value\r\nhello\r\n0\r\n\r\n";
    let mut reader = Http1Reader::new(BytesReader::new(raw));
    let request = read_request(&mut reader)
        .await
        .expect("read")
        .expect("request");
    assert_eq!(request.body.as_deref(), Some(b"hello".as_slice()));
    assert!(reader.buffered().is_empty());
}

#[tokio::test]
async fn oversized_chunk_line_is_rejected() {
    let mut raw =
        Vec::from(&b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n"[..]);
    raw.extend_from_slice(&[b'a'; 5000]);
    raw.extend_from_slice(b"\r\n");
    let mut reader = Http1Reader::new(BytesReader::new(&raw));
    let error = read_request(&mut reader)
        .await
        .expect_err("long chunk line");
    assert!(matches!(error, Http1Error::InvalidChunked(_)), "{error:?}");
}

#[tokio::test]
async fn excessive_chunk_extension_overhead_is_rejected() {
    let extension = "x".repeat(64);
    let mut raw =
        Vec::from(&b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n"[..]);
    for _ in 0..400 {
        raw.extend_from_slice(format!("1;{extension}\r\nX\r\n").as_bytes());
    }
    raw.extend_from_slice(b"0\r\n\r\n");
    let mut reader = Http1Reader::new(BytesReader::new(&raw));
    let error = read_request(&mut reader)
        .await
        .expect_err("extension overhead");
    assert!(matches!(error, Http1Error::InvalidChunked(_)), "{error:?}");
}

#[tokio::test]
async fn trailer_block_between_4_kib_and_16_kib_is_accepted() {
    let mut raw =
        Vec::from(&b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n"[..]);
    for index in 0..500 {
        raw.extend_from_slice(format!("X-Trailer-{index}: value\r\n").as_bytes());
    }
    raw.extend_from_slice(b"\r\n");
    let mut reader = Http1Reader::new(BytesReader::new(&raw));
    let request = read_request(&mut reader)
        .await
        .expect("trailer block")
        .expect("request");
    assert!(request.body.is_some());
    assert!(reader.buffered().is_empty());
}

#[tokio::test]
async fn trailer_block_accepts_exactly_16_kib_and_rejects_one_more() {
    // Each case has one trailer line plus the final blank line: the total is
    // line.len() + 2 (line CRLF) + 2 (blank line CRLF).
    for (line_len, accepted) in [(16_380usize, true), (16_381usize, false)] {
        let mut raw = Vec::from(
            &b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n"[..],
        );
        raw.extend_from_slice(b"X-Long: ");
        raw.extend(std::iter::repeat_n(b'a', line_len - 8));
        raw.extend_from_slice(b"\r\n\r\n");
        let mut reader = Http1Reader::new(BytesReader::new(&raw));
        let result = read_request(&mut reader).await;
        if accepted {
            assert!(result.expect("read").is_some());
            assert!(reader.buffered().is_empty());
        } else {
            assert!(matches!(result, Err(Http1Error::InvalidChunked(_))));
        }
    }
}

#[tokio::test]
async fn oversized_trailer_block_is_rejected() {
    let mut raw =
        Vec::from(&b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n"[..]);
    for index in 0..1400 {
        raw.extend_from_slice(format!("X-Trailer-{index}: value\r\n").as_bytes());
    }
    raw.extend_from_slice(b"\r\n");
    let mut reader = Http1Reader::new(BytesReader::new(&raw));
    let error = read_request(&mut reader).await.expect_err("trailer block");
    assert!(matches!(error, Http1Error::InvalidChunked(_)), "{error:?}");
}

// ---------------------------------------------------------------------------
// H-13/H-14/H-15: status text, close-delimited and bodyless framing
// ---------------------------------------------------------------------------

#[tokio::test]
async fn upstream_status_reason_is_preserved() {
    let raw = b"HTTP/1.1 200 Custom Reason\r\nContent-Length: 0\r\n\r\n";
    let mut reader = Http1Reader::new(BytesReader::new(raw));
    let response = read_response(&mut reader, false).await.expect("read");
    assert_eq!(response.status_text, "Custom Reason");
    let serialized = String::from_utf8_lossy(&serialize_response(&response)).to_string();
    assert!(
        serialized.starts_with("HTTP/1.1 200 Custom Reason\r\n"),
        "{serialized}"
    );
}

#[tokio::test]
async fn unknown_status_falls_back_to_status_code_text() {
    let raw = b"HTTP/1.1 599 Weird\r\nContent-Length: 0\r\n\r\n";
    let mut reader = Http1Reader::new(BytesReader::new(raw));
    let response = read_response(&mut reader, false).await.expect("read");
    assert_eq!(response.status_text, "Weird");
    let serialized = String::from_utf8_lossy(&serialize_response(&response)).to_string();
    assert!(
        serialized.starts_with("HTTP/1.1 599 Weird\r\n"),
        "{serialized}"
    );

    let mut constructed = HttpResponse::new(StatusCode::from_u16(599).unwrap());
    constructed.status_text.clear();
    let serialized = String::from_utf8_lossy(&serialize_response(&constructed)).to_string();
    assert!(
        serialized.starts_with("HTTP/1.1 599 status code 599\r\n"),
        "{serialized}"
    );
}

#[tokio::test]
async fn close_delimited_response_is_marked_and_not_reframed() {
    let raw = b"HTTP/1.1 200 OK\r\n\r\nuntil-eof";
    let mut reader = Http1Reader::new(BytesReader::new(raw));
    let response = read_response(&mut reader, false).await.expect("read");
    assert!(response.close);
    assert!(response.close_delimited);
    assert_eq!(response.body.as_deref(), Some(b"until-eof".as_slice()));
    let serialized = String::from_utf8_lossy(&serialize_response(&response)).to_string();
    assert!(serialized.contains("Connection: close\r\n"), "{serialized}");
    assert!(!serialized.contains("Content-Length"), "{serialized}");
    assert!(serialized.ends_with("\r\n\r\nuntil-eof"), "{serialized}");
}

#[tokio::test]
async fn no_content_keeps_chunked_framing_and_terminator() {
    let raw = b"HTTP/1.1 204 No Content\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
    let mut reader = Http1Reader::new(BytesReader::new(raw));
    let response = read_response(&mut reader, false).await.expect("read");
    assert!(response.chunked);
    assert!(response.body.is_none());
    let serialized = String::from_utf8_lossy(&serialize_response(&response)).to_string();
    assert!(
        serialized.contains("Transfer-Encoding: chunked\r\n"),
        "{serialized}"
    );
    assert!(serialized.ends_with("\r\n\r\n0\r\n\r\n"), "{serialized}");
}

#[tokio::test]
async fn not_modified_content_length_is_suppressed() {
    let raw = b"HTTP/1.1 304 Not Modified\r\nContent-Length: 0\r\n\r\n";
    let mut reader = Http1Reader::new(BytesReader::new(raw));
    let response = read_response(&mut reader, false).await.expect("read");
    let serialized = String::from_utf8_lossy(&serialize_response(&response)).to_string();
    assert!(!serialized.contains("Content-Length"), "{serialized}");
}

#[tokio::test]
async fn head_response_with_chunked_keeps_te_and_has_no_body() {
    let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
    let mut reader = Http1Reader::new(BytesReader::new(raw));
    let response = read_response(&mut reader, true).await.expect("read");
    assert!(response.is_head);
    assert!(response.chunked);
    assert!(response.body.is_none());
    let serialized = String::from_utf8_lossy(&serialize_response(&response)).to_string();
    assert!(
        serialized.contains("Transfer-Encoding: chunked\r\n"),
        "{serialized}"
    );
    assert!(!serialized.contains("Content-Length"), "{serialized}");
    assert!(!serialized.contains("\r\n0\r\n"), "{serialized}");
}

#[tokio::test]
async fn head_response_without_framing_gets_no_content_length_zero() {
    let raw = b"HTTP/1.1 200 OK\r\n\r\n";
    let mut reader = Http1Reader::new(BytesReader::new(raw));
    let response = read_response(&mut reader, true).await.expect("read");
    let serialized = String::from_utf8_lossy(&serialize_response(&response)).to_string();
    assert!(!serialized.contains("Content-Length"), "{serialized}");
}

// ---------------------------------------------------------------------------
// H-16: Pragma: no-cache
// ---------------------------------------------------------------------------

#[tokio::test]
async fn pragma_no_cache_adds_cache_control_for_requests_and_responses() {
    let request_raw = b"GET / HTTP/1.1\r\nHost: a\r\nPragma: no-cache\r\n\r\n";
    let mut reader = Http1Reader::new(BytesReader::new(request_raw));
    let request = read_request(&mut reader)
        .await
        .expect("read")
        .expect("request");
    assert_eq!(request.headers.get("cache-control").unwrap(), "no-cache");
    let serialized = String::from_utf8_lossy(&serialize_request(&request)).to_string();
    assert!(
        serialized.contains("Cache-Control: no-cache\r\n"),
        "{serialized}"
    );
    assert!(serialized.contains("Pragma: no-cache\r\n"), "{serialized}");

    let response_raw = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nPragma: no-cache\r\n\r\n";
    let mut reader = Http1Reader::new(BytesReader::new(response_raw));
    let response = read_response(&mut reader, false).await.expect("read");
    assert_eq!(response.headers.get("cache-control").unwrap(), "no-cache");
}

#[tokio::test]
async fn existing_cache_control_is_not_replaced_by_pragma() {
    let raw = b"GET / HTTP/1.1\r\nHost: a\r\nPragma: no-cache\r\nCache-Control: max-age=5\r\n\r\n";
    let mut reader = Http1Reader::new(BytesReader::new(raw));
    let request = read_request(&mut reader)
        .await
        .expect("read")
        .expect("request");
    assert_eq!(request.headers.get("cache-control").unwrap(), "max-age=5");
}

// ---------------------------------------------------------------------------
// H-17: Host always written and CONNECT targets
// ---------------------------------------------------------------------------

#[tokio::test]
async fn host_is_always_written_even_when_empty() {
    let raw = b"GET / HTTP/1.1\r\n\r\n";
    let mut reader = Http1Reader::new(BytesReader::new(raw));
    let request = read_request(&mut reader)
        .await
        .expect("read")
        .expect("request");
    assert_eq!(request.host, "");
    let serialized = String::from_utf8_lossy(&serialize_request(&request)).to_string();
    assert!(
        serialized.starts_with("GET / HTTP/1.1\r\nHost: \r\n"),
        "{serialized}"
    );
}

#[tokio::test]
async fn connect_origin_form_keeps_host_header_separate() {
    let raw = b"CONNECT /rpc HTTP/1.1\r\nHost: a.example\r\n\r\n";
    let mut reader = Http1Reader::new(BytesReader::new(raw));
    let request = read_request(&mut reader)
        .await
        .expect("read")
        .expect("request");
    assert_eq!(request.host, "a.example");
    assert_eq!(request.request_uri(), "/rpc");
    let serialized = String::from_utf8_lossy(&serialize_request(&request)).to_string();
    assert!(
        serialized.starts_with("CONNECT /rpc HTTP/1.1\r\n"),
        "{serialized}"
    );
    assert!(serialized.contains("Host: a.example\r\n"), "{serialized}");
}

#[tokio::test]
async fn connect_authority_form_uses_target_as_host() {
    let raw = b"CONNECT example.com:443 HTTP/1.1\r\nHost: other.example:1\r\n\r\n";
    let mut reader = Http1Reader::new(BytesReader::new(raw));
    let request = read_request(&mut reader)
        .await
        .expect("read")
        .expect("request");
    assert_eq!(request.host, "example.com:443");
    let serialized = String::from_utf8_lossy(&serialize_request(&request)).to_string();
    assert!(
        serialized.starts_with("CONNECT example.com:443 HTTP/1.1\r\n"),
        "{serialized}"
    );
    assert!(
        serialized.contains("Host: example.com:443\r\n"),
        "{serialized}"
    );
}

#[tokio::test]
async fn connect_authority_explicit_port_matches_go_dest_port() {
    let raw = b"CONNECT example.com:443 HTTP/1.1\r\nHost: other.example:1\r\n\r\n";
    let mut reader = Http1Reader::new(BytesReader::new(raw));
    let request = read_request(&mut reader)
        .await
        .expect("read")
        .expect("request");
    let mut metadata = Metadata::new();
    metadata.update_request(request);
    // Explicit request ports yield "" in Go's Metadata.DestPort.
    assert_eq!(metadata.dest_port(), "");

    let raw = b"CONNECT example.com HTTP/1.1\r\n\r\n";
    let mut reader = Http1Reader::new(BytesReader::new(raw));
    let request = read_request(&mut reader)
        .await
        .expect("read")
        .expect("request");
    let mut metadata = Metadata::new();
    metadata.update_request(request);
    assert_eq!(metadata.dest_port(), "80");
}

// ---------------------------------------------------------------------------
// H-18/H-19: leading CRLF and obsolete folding
// ---------------------------------------------------------------------------

#[tokio::test]
async fn leading_crlf_between_requests_is_rejected() {
    let raw = b"\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n";
    let mut reader = Http1Reader::new(BytesReader::new(raw));
    let error = read_request(&mut reader).await.expect_err("leading CRLF");
    assert!(matches!(error, Http1Error::Parse(_)), "{error:?}");
}

#[tokio::test]
async fn obsolete_header_folding_is_accepted() {
    let raw = b"GET / HTTP/1.1\r\nX-Fold: one  \r\n two\r\n\tthree\r\nHost: a\r\n\r\n";
    let mut reader = Http1Reader::new(BytesReader::new(raw));
    let request = read_request(&mut reader)
        .await
        .expect("read")
        .expect("request");
    assert_eq!(request.headers.get("x-fold").unwrap(), "one two three");
    let serialized = String::from_utf8_lossy(&serialize_request(&request)).to_string();
    assert!(
        serialized.contains("X-Fold: one two three\r\n"),
        "{serialized}"
    );
}

// ---------------------------------------------------------------------------
// H-20: header count/size limits
// ---------------------------------------------------------------------------

#[tokio::test]
async fn more_than_256_headers_are_accepted() {
    let mut raw = Vec::from(&b"GET / HTTP/1.1\r\nHost: a\r\n"[..]);
    for index in 0..300 {
        raw.extend_from_slice(format!("X-Header-{index}: value\r\n").as_bytes());
    }
    raw.extend_from_slice(b"\r\n");
    let mut reader = Http1Reader::new(BytesReader::new(&raw));
    let request = read_request(&mut reader)
        .await
        .expect("read")
        .expect("request");
    assert_eq!(request.headers.len(), 300);
    assert_eq!(request.headers.get("x-header-299").unwrap(), "value");
}

#[tokio::test]
async fn heads_over_one_mib_are_accepted_by_default() {
    let mut raw = Vec::from(&b"GET / HTTP/1.1\r\nHost: a\r\n"[..]);
    let value = "v".repeat(1000);
    for index in 0..1100 {
        raw.extend_from_slice(format!("X-Pad-{index}: {value}\r\n").as_bytes());
    }
    raw.extend_from_slice(b"\r\n");
    assert!(raw.len() > 1024 * 1024);
    let mut reader = Http1Reader::new(BytesReader::new(&raw));
    let request = read_request(&mut reader)
        .await
        .expect("read")
        .expect("request");
    assert_eq!(request.headers.len(), 1100);
}

#[tokio::test]
async fn configured_head_limit_rejects_large_heads() {
    let mut raw = Vec::from(&b"GET / HTTP/1.1\r\nHost: a\r\n"[..]);
    raw.extend_from_slice(format!("X-Pad: {}\r\n", "v".repeat(2048)).as_bytes());
    raw.extend_from_slice(b"\r\n");
    let mut reader = Http1Reader::new(BytesReader::new(&raw)).with_max_head_bytes(1024);
    let error = read_request(&mut reader).await.expect_err("head limit");
    assert!(
        matches!(error, Http1Error::HeadersTooLarge(1024)),
        "{error:?}"
    );
}

// ---------------------------------------------------------------------------
// F8/H-01: head/body separation and streaming pass-through
// ---------------------------------------------------------------------------

/// A reader that produces an endless close-delimited body after an optional
/// prefix and never returns EOF.
struct EndlessReader {
    prefix: Vec<u8>,
    pos: usize,
    produced: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

impl AsyncRead for EndlessReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pos < self.prefix.len() {
            let remaining = &self.prefix[self.pos..];
            let take = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..take]);
            self.pos += take;
            return Poll::Ready(Ok(()));
        }
        let take = buf.remaining().min(4096);
        let data = vec![b'x'; take];
        buf.put_slice(&data);
        self.produced
            .fetch_add(take, std::sync::atomic::Ordering::Relaxed);
        Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn close_delimited_cap_is_enforced_before_eof() {
    // F9: a never-ending close-delimited body must fail while reading, not
    // after `read_to_end` has already allocated everything.
    let produced = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let endless = EndlessReader {
        prefix: b"HTTP/1.1 200 OK\r\n\r\n".to_vec(),
        pos: 0,
        produced: produced.clone(),
    };
    let mut reader = Http1Reader::new(endless);
    let error = reader
        .read_to_end_bounded(64 * 1024)
        .await
        .expect_err("endless body must hit the cap");
    assert!(matches!(error, Http1Error::BodyTooLarge), "{error:?}");
    assert!(
        produced.load(std::sync::atomic::Ordering::Relaxed) < 1024 * 1024,
        "reader produced far more than the cap before failing"
    );
}

#[tokio::test]
async fn request_head_is_parsed_without_consuming_the_body() {
    let raw = b"POST /submit HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\n\r\nhello";
    let mut reader = Http1Reader::new(BytesReader::new(raw));
    let (request, plan) = read_request_head(&mut reader)
        .await
        .expect("read")
        .expect("request");
    assert_eq!(request.body, None);
    assert_eq!(plan.framing, BodyFraming::ContentLength(5));
    assert!(
        reader.buffered().starts_with(b"hello"),
        "head parsing must not consume the body"
    );

    let head = String::from_utf8_lossy(&serialize_request_head(&request, &plan)).to_string();
    assert!(head.contains("Content-Length: 5\r\n"), "{head}");
    assert!(
        !head.contains("hello"),
        "head-only serialization wrote a body"
    );

    let mut body = plan.stream(&mut reader);
    let mut copied = Vec::new();
    while let Some(chunk) = body.next_chunk().await.expect("body chunk") {
        copied.extend_from_slice(&chunk);
    }
    assert_eq!(copied, b"hello");
}

#[tokio::test]
async fn chunked_response_body_streams_raw_chunks_and_trailers() {
    let wire_body = b"3\r\nabc\r\n2\r\nde\r\n0\r\nX-T: v\r\n\r\n";
    let mut raw = Vec::from(&b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"[..]);
    raw.extend_from_slice(wire_body);
    let mut reader = Http1Reader::new(BytesReader::new(&raw));
    let (response, plan) = read_response_head(&mut reader, false).await.expect("read");
    assert_eq!(plan.framing, BodyFraming::Chunked);
    let head = String::from_utf8_lossy(&serialize_response_head(&response, &plan)).to_string();
    assert!(head.contains("Transfer-Encoding: chunked\r\n"), "{head}");
    assert!(!head.contains("Content-Length"), "{head}");

    let mut body = plan.stream(&mut reader);
    let mut copied = Vec::new();
    while let Some(chunk) = body.next_chunk().await.expect("body chunk") {
        copied.extend_from_slice(&chunk);
    }
    assert_eq!(
        copied.as_slice(),
        wire_body,
        "streaming must preserve raw chunk framing and trailers"
    );
}

#[tokio::test]
async fn close_delimited_response_head_streams_until_eof() {
    let raw = b"HTTP/1.1 200 OK\r\n\r\nuntil-eof";
    let mut reader = Http1Reader::new(BytesReader::new(raw));
    let (response, plan) = read_response_head(&mut reader, false).await.expect("read");
    assert_eq!(plan.framing, BodyFraming::CloseDelimited);
    let head = String::from_utf8_lossy(&serialize_response_head(&response, &plan)).to_string();
    assert!(head.contains("Connection: close\r\n"), "{head}");
    assert!(!head.contains("Content-Length"), "{head}");
    let mut body = plan.stream(&mut reader);
    let mut copied = Vec::new();
    while let Some(chunk) = body.next_chunk().await.expect("body chunk") {
        copied.extend_from_slice(&chunk);
    }
    assert_eq!(copied, b"until-eof");
}

#[tokio::test]
async fn head_only_serialization_preserves_request_framing() {
    let raw = b"POST /submit HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
    let mut reader = Http1Reader::new(BytesReader::new(raw));
    let (request, plan) = read_request_head(&mut reader)
        .await
        .expect("read")
        .expect("request");
    let head = String::from_utf8_lossy(&serialize_request_head(&request, &plan)).to_string();
    assert!(head.contains("Transfer-Encoding: chunked\r\n"), "{head}");
    assert!(!head.contains("Content-Length: 0"), "{head}");

    let raw = b"POST /submit HTTP/1.1\r\nHost: a\r\n\r\n";
    let mut reader = Http1Reader::new(BytesReader::new(raw));
    let (request, plan) = read_request_head(&mut reader)
        .await
        .expect("read")
        .expect("request");
    let head = String::from_utf8_lossy(&serialize_request_head(&request, &plan)).to_string();
    assert!(
        head.contains("Content-Length: 0\r\n"),
        "bodyless POST needs Go's explicit zero: {head}"
    );

    let raw = b"GET / HTTP/1.1\r\nHost: a\r\nContent-Length: 0\r\n\r\n";
    let mut reader = Http1Reader::new(BytesReader::new(raw));
    let (request, plan) = read_request_head(&mut reader)
        .await
        .expect("read")
        .expect("request");
    let head = String::from_utf8_lossy(&serialize_request_head(&request, &plan)).to_string();
    assert!(
        !head.contains("Content-Length"),
        "bodyless GET must not synthesize a length: {head}"
    );
}
