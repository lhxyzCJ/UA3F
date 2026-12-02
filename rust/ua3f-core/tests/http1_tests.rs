//! Tests for the HTTP/1.1 message layer.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use http::{Method, StatusCode, Version};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use ua3f_core::common::http1::{
    read_request, read_response, serialize_request, serialize_response, write_request,
    write_response, Http1Error, Http1Reader,
};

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
    let request = read_request(&mut reader).await.expect("read").expect("request");

    assert_eq!(request.method, Method::GET);
    assert_eq!(request.request_uri(), "/path?q=1");
    assert_eq!(request.version, Version::HTTP_11);
    assert_eq!(request.host, "example.com");
    assert_eq!(request.headers.get("user-agent").unwrap(), "test-agent");
    assert!(request.headers.get("host").is_none(), "Host header moves to host field");
    assert!(request.body.is_none());
}

#[tokio::test]
async fn read_request_with_content_length_body() {
    let raw = b"POST /submit HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\n\r\nhello";
    let mut reader = reader(raw);
    let request = read_request(&mut reader).await.expect("read").expect("request");
    assert_eq!(request.method, Method::POST);
    assert_eq!(request.body.as_deref(), Some(b"hello".as_slice()));
}

#[tokio::test]
async fn read_request_with_chunked_body() {
    let raw = b"POST /submit HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
    let mut reader = reader(raw);
    let request = read_request(&mut reader).await.expect("read").expect("request");
    assert_eq!(request.body.as_deref(), Some(b"hello world".as_slice()));
}

#[tokio::test]
async fn read_request_absolute_form() {
    let raw = b"GET http://example.com/hello?x=1 HTTP/1.1\r\nHost: example.com\r\n\r\n";
    let mut reader = reader(raw);
    let request = read_request(&mut reader).await.expect("read").expect("request");
    assert_eq!(request.request_uri(), "/hello?x=1");
    assert_eq!(request.host, "example.com");
}

#[tokio::test]
async fn read_request_http_1_0() {
    let raw = b"GET / HTTP/1.0\r\n\r\n";
    let mut reader = reader(raw);
    let request = read_request(&mut reader).await.expect("read").expect("request");
    assert_eq!(request.version, Version::HTTP_10);
}

#[tokio::test]
async fn read_pipelined_requests() {
    let raw = b"GET /one HTTP/1.1\r\nHost: example.com\r\n\r\nGET /two HTTP/1.1\r\nHost: example.com\r\n\r\n";
    let mut reader = reader(raw);
    let first = read_request(&mut reader).await.expect("read").expect("first");
    let second = read_request(&mut reader).await.expect("read").expect("second");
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
async fn read_response_chunked() {
    let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n";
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
    let parsed = read_request(&mut reader).await.expect("read").expect("request");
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
async fn oversized_headers_error() {
    let mut raw = Vec::from(&b"GET / HTTP/1.1\r\n"[..]);
    for index in 0..80000 {
        raw.extend_from_slice(format!("X-Pad-{index}: value\r\n").as_bytes());
    }
    raw.extend_from_slice(b"\r\n");
    let mut reader = reader(&raw);
    let error = read_request(&mut reader).await.expect_err("too large");
    assert!(matches!(error, Http1Error::HeadersTooLarge(_)));
}

#[tokio::test]
async fn read_request_chunked_keeps_framing_and_trailers() {
    let raw = b"POST /x HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\nTrailer: X-T\r\n\r\n5\r\nhello\r\n0\r\nX-T: v\r\n\r\n";
    let mut reader = Http1Reader::new(BytesReader::new(raw));
    let request = read_request(&mut reader).await.expect("read").expect("request");
    assert!(request.chunked);
    assert_eq!(request.body.as_deref(), Some(&b"hello"[..]));
    assert_eq!(
        request.trailers.get("x-t").and_then(|value| value.to_str().ok()),
        Some("v")
    );
    let serialized = String::from_utf8_lossy(&serialize_request(&request)).to_string();
    assert!(serialized.contains("Transfer-Encoding: chunked"), "{serialized}");
    assert!(serialized.contains("X-T: v"), "{serialized}");
    assert!(!serialized.contains("Content-Length"), "{serialized}");
}

#[tokio::test]
async fn read_request_absolute_form_uses_target_authority() {
    let raw = b"GET http://a.example/x HTTP/1.1\r\nHost: b.example\r\n\r\n";
    let mut reader = Http1Reader::new(BytesReader::new(raw));
    let request = read_request(&mut reader).await.expect("read").expect("request");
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
    let request = read_request(&mut reader).await.expect("read").expect("request");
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
    let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\nX-T: v\r\n\r\n";
    let mut reader = Http1Reader::new(BytesReader::new(raw));
    let response = read_response(&mut reader, false).await.expect("read");
    assert!(response.chunked);
    assert_eq!(response.body.as_deref(), Some(&b"ok"[..]));
    let serialized = String::from_utf8_lossy(&serialize_response(&response)).to_string();
    assert!(serialized.contains("Transfer-Encoding: chunked"), "{serialized}");
    assert!(serialized.contains("X-T: v"), "{serialized}");
}

#[tokio::test]
async fn head_response_preserves_content_length() {
    let raw = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 12\r\n\r\n";
    let mut reader = Http1Reader::new(BytesReader::new(raw));
    let response = read_response(&mut reader, true).await.expect("read");
    assert!(response.body.is_none());
    let serialized = String::from_utf8_lossy(&serialize_response(&response)).to_string();
    assert!(serialized.contains("Content-Length: 12\r\n"), "{serialized}");
    assert!(!serialized.contains("Content-Length: 0\r\n"), "{serialized}");
}

#[tokio::test]
async fn serialized_headers_use_go_canonical_casing_and_order() {
    let raw = b"HTTP/1.1 200 OK\r\nx-zed: 1\r\nx-alpha: 2\r\nContent-Type: text/plain\r\n\r\n";
    let mut reader = Http1Reader::new(BytesReader::new(raw));
    let response = read_response(&mut reader, false).await.expect("read");
    let serialized = String::from_utf8_lossy(&serialize_response(&response)).to_string();
    let content_type = serialized.find("Content-Type: text/plain\r\n").expect("content type");
    let x_alpha = serialized.find("X-Alpha: 2\r\n").expect("x-alpha");
    let x_zed = serialized.find("X-Zed: 1\r\n").expect("x-zed");
    assert!(content_type < x_alpha && x_alpha < x_zed, "{serialized}");
}
