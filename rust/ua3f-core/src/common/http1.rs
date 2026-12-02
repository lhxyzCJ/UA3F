//! HTTP/1.1 message layer used by the server port.
//!
//! The Go server relies on `net/http` (`http.ReadRequest`, `Request.Write`,
//! `http.ReadResponse`, `Response.Write`) plus a pooled `bufio.Reader`. This
//! module provides the equivalent pieces over [`AsyncRead`]/[`AsyncWrite`]:
//!
//! * [`Http1Reader`] — a buffered reader with `bufio.Reader`-style peeking
//!   (used for sniffing and for HTTP message parsing).
//! * [`read_request`] / [`read_response`] — parse one message, including body
//!   framing (`Content-Length`, chunked transfer encoding, close-delimited
//!   responses and bodyless statuses).
//! * [`write_request`] / [`write_response`] — serialize a message with a
//!   single, well-defined framing (the body is buffered, so `Content-Length`
//!   is always written when a body is present).

use std::io;
use std::str::FromStr;

use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri, Version};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::metadata::{HttpRequest, HttpResponse};

/// Maximum size of a message head (start line + headers).
pub const MAX_HEADER_BYTES: usize = 1024 * 1024;

/// Errors raised while reading or writing HTTP/1.1 messages.
#[derive(Debug, thiserror::Error)]
pub enum Http1Error {
    #[error("io: {0}")]
    Io(#[from] io::Error),
    #[error("connection closed before a complete HTTP message was received")]
    Eof,
    #[error("malformed HTTP message: {0}")]
    Parse(String),
    #[error("HTTP message headers exceed {0} bytes")]
    HeadersTooLarge(usize),
    #[error("unsupported transfer encoding: {0}")]
    UnsupportedTransferEncoding(String),
    #[error("invalid chunked body: {0}")]
    InvalidChunked(String),
}

/// A buffered reader with `bufio.Reader`-like `Peek` semantics.
///
/// The reader owns the underlying stream; bytes consumed during sniffing stay
/// buffered until they are parsed or copied.
pub struct Http1Reader<S> {
    inner: S,
    buf: Vec<u8>,
    pos: usize,
    eof: bool,
}

impl<S> Http1Reader<S> {
    pub fn new(inner: S) -> Self {
        Self {
            inner,
            buf: Vec::new(),
            pos: 0,
            eof: false,
        }
    }

    /// Bytes currently buffered and not yet consumed.
    pub fn buffered(&self) -> &[u8] {
        &self.buf[self.pos..]
    }

    /// Number of buffered bytes (`bufio.Reader.Buffered`).
    pub fn buffered_len(&self) -> usize {
        self.buf.len() - self.pos
    }

    /// Consumes `n` buffered bytes.
    pub fn consume(&mut self, n: usize) {
        self.pos = (self.pos + n).min(self.buf.len());
    }

    /// Takes the currently buffered bytes out of the reader.
    pub fn take_buffered(&mut self) -> Vec<u8> {
        let taken = self.buf[self.pos..].to_vec();
        self.buf.clear();
        self.pos = 0;
        taken
    }

    /// Returns the underlying stream, dropping any buffered bytes.
    pub fn into_inner(self) -> S {
        self.inner
    }

    /// Returns a reference to the underlying stream.
    pub fn get_ref(&self) -> &S {
        &self.inner
    }

    /// Returns a mutable reference to the underlying stream.
    pub fn get_mut(&mut self) -> &mut S {
        &mut self.inner
    }
}

impl<S: AsyncRead + Unpin> Http1Reader<S> {
    /// Reads more bytes into the buffer. Returns `0` at end of stream.
    pub async fn fill(&mut self) -> io::Result<usize> {
        if self.eof {
            return Ok(0);
        }
        if self.pos == self.buf.len() {
            self.buf.clear();
            self.pos = 0;
        } else if self.pos > 64 * 1024 {
            self.buf.drain(..self.pos);
            self.pos = 0;
        }
        let mut chunk = [0u8; 16 * 1024];
        let read = self.inner.read(&mut chunk).await?;
        if read == 0 {
            self.eof = true;
        } else {
            self.buf.extend_from_slice(&chunk[..read]);
        }
        Ok(read)
    }

    /// Ensures at least `n` bytes are buffered (or EOF is reached) and returns
    /// the buffered slice.
    pub async fn peek(&mut self, n: usize) -> io::Result<&[u8]> {
        while self.buffered_len() < n && !self.eof {
            self.fill().await?;
        }
        Ok(self.buffered())
    }

    /// Reads one CRLF-terminated line (without the terminator).
    pub async fn read_line(&mut self, max: usize) -> Result<String, Http1Error> {
        loop {
            if let Some(index) = find_crlf(self.buffered()) {
                let line = String::from_utf8_lossy(&self.buffered()[..index]).into_owned();
                self.consume(index + 2);
                return Ok(line);
            }
            if self.buffered_len() > max {
                return Err(Http1Error::HeadersTooLarge(max));
            }
            if self.fill().await? == 0 {
                return Err(Http1Error::Eof);
            }
        }
    }

    /// Reads the raw head (start line + headers, including the final CRLF).
    pub async fn read_head(&mut self) -> Result<Vec<u8>, Http1Error> {
        loop {
            if let Some(index) = find_double_crlf(self.buffered()) {
                let end = index + 4;
                if end > MAX_HEADER_BYTES {
                    return Err(Http1Error::HeadersTooLarge(MAX_HEADER_BYTES));
                }
                let head = self.buffered()[..end].to_vec();
                self.consume(end);
                return Ok(head);
            }
            if self.buffered_len() > MAX_HEADER_BYTES {
                return Err(Http1Error::HeadersTooLarge(MAX_HEADER_BYTES));
            }
            if self.fill().await? == 0 {
                return Err(Http1Error::Eof);
            }
        }
    }

    /// Reads exactly `n` bytes.
    pub async fn read_exact_bytes(&mut self, n: usize) -> Result<Vec<u8>, Http1Error> {
        let mut out = Vec::with_capacity(n);
        while out.len() < n {
            let buffered = self.buffered();
            let take = (n - out.len()).min(buffered.len());
            out.extend_from_slice(&buffered[..take]);
            self.consume(take);
            if out.len() == n {
                break;
            }
            if self.fill().await? == 0 {
                return Err(Http1Error::Eof);
            }
        }
        Ok(out)
    }

    /// Reads a chunked transfer-encoded body.
    pub async fn read_chunked(&mut self) -> Result<Vec<u8>, Http1Error> {
        let mut out = Vec::new();
        loop {
            let line = self.read_line(8 * 1024).await?;
            let size_part = line.split(';').next().unwrap_or("").trim();
            let size = usize::from_str_radix(size_part, 16)
                .map_err(|_| Http1Error::InvalidChunked(format!("invalid chunk size {size_part:?}")))?;
            if size == 0 {
                // Trailer section.
                loop {
                    let trailer = self.read_line(8 * 1024).await?;
                    if trailer.is_empty() {
                        return Ok(out);
                    }
                }
            }
            out.extend_from_slice(&self.read_exact_bytes(size).await?);
            let terminator = self.read_line(2).await?;
            if !terminator.is_empty() {
                return Err(Http1Error::InvalidChunked(format!(
                    "missing CRLF after chunk data, got {terminator:?}"
                )));
            }
        }
    }

    /// Reads until end of stream.
    pub async fn read_to_end(&mut self) -> Result<Vec<u8>, Http1Error> {
        let mut out = Vec::new();
        loop {
            if self.buffered_len() > 0 {
                let buffered = self.buffered().to_vec();
                out.extend_from_slice(&buffered);
                self.consume(buffered.len());
            }
            if self.fill().await? == 0 {
                return Ok(out);
            }
        }
    }
}

/// Reads one HTTP request (or `None` when the connection ended cleanly).
pub async fn read_request<S: AsyncRead + Unpin>(
    reader: &mut Http1Reader<S>,
) -> Result<Option<HttpRequest>, Http1Error> {
    // Tolerate stray CRLFs between pipelined requests.
    loop {
        if reader.buffered_len() == 0 && reader.fill().await? == 0 {
            return Ok(None);
        }
        if reader.buffered().starts_with(b"\r\n") {
            reader.consume(2);
            continue;
        }
        break;
    }

    let head = reader.read_head().await?;
    let (method, uri, version, host, headers) = parse_request_head(&head)?;
    let body = read_body(reader, &headers, None).await?;
    let mut request = HttpRequest::new(method, uri);
    request.version = version;
    request.headers = headers;
    request.host = host;
    request.body = body;
    Ok(Some(request))
}

/// Reads one HTTP response.
pub async fn read_response<S: AsyncRead + Unpin>(
    reader: &mut Http1Reader<S>,
) -> Result<HttpResponse, Http1Error> {
    let head = reader.read_head().await?;
    let (status, version, headers) = parse_response_head(&head)?;
    let body = read_body(reader, &headers, Some(status)).await?;
    let mut response = HttpResponse::new(status);
    response.version = version;
    response.headers = headers;
    response.body = body;
    Ok(response)
}

/// Writes one HTTP request.
pub async fn write_request<W: AsyncWrite + Unpin>(
    writer: &mut W,
    request: &HttpRequest,
) -> io::Result<()> {
    writer.write_all(&serialize_request(request)).await?;
    writer.flush().await?;
    Ok(())
}

/// Serializes one HTTP request (synchronous variant of [`write_request`]).
pub fn serialize_request(request: &HttpRequest) -> Vec<u8> {
    let mut head = Vec::with_capacity(256);
    head.extend_from_slice(request.method.as_str().as_bytes());
    head.push(b' ');
    head.extend_from_slice(request.request_uri().as_bytes());
    head.push(b' ');
    head.extend_from_slice(version_str(request.version).as_bytes());
    head.extend_from_slice(b"\r\n");

    let has_body = request.body.is_some();
    for (name, value) in request.headers.iter() {
        if *name == http::header::HOST
            || *name == http::header::CONTENT_LENGTH
            || (has_body && *name == http::header::TRANSFER_ENCODING)
        {
            continue;
        }
        head.extend_from_slice(name.as_str().as_bytes());
        head.extend_from_slice(b": ");
        head.extend_from_slice(value.as_bytes());
        head.extend_from_slice(b"\r\n");
    }
    if !request.host.is_empty() {
        head.extend_from_slice(b"Host: ");
        head.extend_from_slice(request.host.as_bytes());
        head.extend_from_slice(b"\r\n");
    }
    if let Some(body) = &request.body {
        head.extend_from_slice(format!("Content-Length: {}\r\n", body.len()).as_bytes());
    } else if request.headers.contains_key(http::header::CONTENT_LENGTH) {
        head.extend_from_slice(b"Content-Length: 0\r\n");
    }
    head.extend_from_slice(b"\r\n");
    if let Some(body) = &request.body {
        head.extend_from_slice(body);
    }
    head
}

/// Writes one HTTP response.
pub async fn write_response<W: AsyncWrite + Unpin>(
    writer: &mut W,
    response: &HttpResponse,
) -> io::Result<()> {
    writer.write_all(&serialize_response(response)).await?;
    writer.flush().await?;
    Ok(())
}

/// Serializes one HTTP response (synchronous variant of [`write_response`]).
pub fn serialize_response(response: &HttpResponse) -> Vec<u8> {
    let mut head = Vec::with_capacity(256);
    head.extend_from_slice(version_str(response.version).as_bytes());
    head.push(b' ');
    head.extend_from_slice(response.status.as_u16().to_string().as_bytes());
    if let Some(reason) = response.status.canonical_reason() {
        head.push(b' ');
        head.extend_from_slice(reason.as_bytes());
    }
    head.extend_from_slice(b"\r\n");

    let has_body = response.body.is_some();
    for (name, value) in response.headers.iter() {
        if *name == http::header::CONTENT_LENGTH
            || (has_body && *name == http::header::TRANSFER_ENCODING)
        {
            continue;
        }
        head.extend_from_slice(name.as_str().as_bytes());
        head.extend_from_slice(b": ");
        head.extend_from_slice(value.as_bytes());
        head.extend_from_slice(b"\r\n");
    }
    let body_allowed = response_body_allowed(response.status);
    if let Some(body) = &response.body {
        head.extend_from_slice(format!("Content-Length: {}\r\n", body.len()).as_bytes());
    } else if body_allowed {
        head.extend_from_slice(b"Content-Length: 0\r\n");
    }
    head.extend_from_slice(b"\r\n");
    if let Some(body) = &response.body {
        head.extend_from_slice(body);
    }
    head
}

fn version_str(version: Version) -> &'static str {
    match version {
        Version::HTTP_10 => "HTTP/1.0",
        Version::HTTP_2 => "HTTP/2.0",
        Version::HTTP_3 => "HTTP/3.0",
        _ => "HTTP/1.1",
    }
}

fn parse_version(version: Option<u8>) -> Version {
    match version {
        Some(0) => Version::HTTP_10,
        Some(2) => Version::HTTP_2,
        _ => Version::HTTP_11,
    }
}

fn parse_request_head(
    head: &[u8],
) -> Result<(Method, Uri, Version, String, HeaderMap), Http1Error> {
    let mut headers = [httparse::EMPTY_HEADER; 128];
    let mut parsed = httparse::Request::new(&mut headers);
    match parsed.parse(head) {
        Ok(httparse::Status::Complete(_)) => {}
        Ok(httparse::Status::Partial) => {
            return Err(Http1Error::Parse("incomplete request head".to_string()))
        }
        Err(error) => return Err(Http1Error::Parse(error.to_string())),
    }

    let method_raw = parsed
        .method
        .ok_or_else(|| Http1Error::Parse("missing request method".to_string()))?;
    let path = parsed
        .path
        .ok_or_else(|| Http1Error::Parse("missing request target".to_string()))?;
    let version = parse_version(parsed.version);
    let method = Method::from_bytes(method_raw.as_bytes())
        .map_err(|error| Http1Error::Parse(format!("invalid method {method_raw:?}: {error}")))?;

    let mut header_map = HeaderMap::new();
    for header in parsed.headers.iter() {
        let name = HeaderName::from_bytes(header.name.as_bytes())
            .map_err(|error| Http1Error::Parse(format!("invalid header name: {error}")))?;
        let value = HeaderValue::from_bytes(header.value)
            .map_err(|error| Http1Error::Parse(format!("invalid header value: {error}")))?;
        header_map.append(name, value);
    }

    let mut host = header_map
        .get(http::header::HOST)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
        .to_string();
    header_map.remove(http::header::HOST);

    let (uri, authority) = if method == Method::CONNECT {
        (Uri::from_static("/"), path.to_string())
    } else {
        let uri = Uri::from_str(path)
            .map_err(|error| Http1Error::Parse(format!("invalid request target {path:?}: {error}")))?;
        let authority = uri
            .authority()
            .map(|authority| authority.as_str().to_string())
            .unwrap_or_default();
        (uri, authority)
    };
    if host.is_empty() {
        host = authority;
    }

    Ok((method, uri, version, host, header_map))
}

fn parse_response_head(head: &[u8]) -> Result<(StatusCode, Version, HeaderMap), Http1Error> {
    let mut headers = [httparse::EMPTY_HEADER; 128];
    let mut parsed = httparse::Response::new(&mut headers);
    match parsed.parse(head) {
        Ok(httparse::Status::Complete(_)) => {}
        Ok(httparse::Status::Partial) => {
            return Err(Http1Error::Parse("incomplete response head".to_string()))
        }
        Err(error) => return Err(Http1Error::Parse(error.to_string())),
    }

    let code = parsed
        .code
        .ok_or_else(|| Http1Error::Parse("missing response status code".to_string()))?;
    let status = StatusCode::from_u16(code)
        .map_err(|error| Http1Error::Parse(format!("invalid status code {code}: {error}")))?;
    let version = parse_version(parsed.version);

    let mut header_map = HeaderMap::new();
    for header in parsed.headers.iter() {
        let name = HeaderName::from_bytes(header.name.as_bytes())
            .map_err(|error| Http1Error::Parse(format!("invalid header name: {error}")))?;
        let value = HeaderValue::from_bytes(header.value)
            .map_err(|error| Http1Error::Parse(format!("invalid header value: {error}")))?;
        header_map.append(name, value);
    }

    Ok((status, version, header_map))
}

async fn read_body<S: AsyncRead + Unpin>(
    reader: &mut Http1Reader<S>,
    headers: &HeaderMap,
    status: Option<StatusCode>,
) -> Result<Option<Vec<u8>>, Http1Error> {
    if let Some(status) = status {
        if !response_body_allowed(status) {
            return Ok(None);
        }
    }

    if let Some(encoding) = headers.get(http::header::TRANSFER_ENCODING) {
        let encoding = encoding.to_str().unwrap_or("").to_ascii_lowercase();
        if encoding.contains("chunked") {
            return Ok(Some(reader.read_chunked().await?));
        }
        return Err(Http1Error::UnsupportedTransferEncoding(encoding));
    }

    if let Some(length) = headers.get(http::header::CONTENT_LENGTH) {
        let length = length
            .to_str()
            .ok()
            .and_then(|value| value.trim().parse::<usize>().ok())
            .ok_or_else(|| Http1Error::Parse("invalid Content-Length".to_string()))?;
        if length == 0 {
            return Ok(None);
        }
        return Ok(Some(reader.read_exact_bytes(length).await?));
    }

    match status {
        // Requests without framing have no body.
        None => Ok(None),
        // Responses without framing are delimited by the connection close.
        Some(_) => Ok(Some(reader.read_to_end().await?)),
    }
}

/// Whether a response with this status may carry a body (`net/http` rules).
pub fn response_body_allowed(status: StatusCode) -> bool {
    let code = status.as_u16();
    !(code < 200 || code == 204 || code == 304)
}

fn find_crlf(haystack: &[u8]) -> Option<usize> {
    haystack.windows(2).position(|window| window == b"\r\n")
}

fn find_double_crlf(haystack: &[u8]) -> Option<usize> {
    haystack.windows(4).position(|window| window == b"\r\n\r\n")
}
