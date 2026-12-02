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
/// Cap on a buffered message body (the Go implementation streams bodies; the
/// Rust port buffers them, so an attacker-supplied Content-Length must not be
/// able to allocate without bound).
pub const MAX_BODY_BYTES: usize = 64 * 1024 * 1024;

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
    #[error("message body is too large")]
    BodyTooLarge,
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
        if n > MAX_BODY_BYTES {
            return Err(Http1Error::BodyTooLarge);
        }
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

    /// Reads a chunked transfer-encoded body and its trailing headers.
    pub async fn read_chunked(&mut self) -> Result<(Vec<u8>, HeaderMap), Http1Error> {
        let mut out = Vec::new();
        let mut trailers = HeaderMap::new();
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
                        return Ok((out, trailers));
                    }
                    if let Some((name, value)) = trailer.split_once(':') {
                        let name = HeaderName::from_bytes(name.trim().as_bytes())
                            .map_err(|error| Http1Error::Parse(format!("invalid trailer name: {error}")))?;
                        let value = HeaderValue::from_bytes(value.trim().as_bytes())
                            .map_err(|error| Http1Error::Parse(format!("invalid trailer value: {error}")))?;
                        trailers.append(name, value);
                    }
                }
            }
            if out.len().saturating_add(size) > MAX_BODY_BYTES {
                return Err(Http1Error::BodyTooLarge);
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

/// Reads one request head (or `None` when the connection ended cleanly).
async fn read_request_head_parts<S: AsyncRead + Unpin>(
    reader: &mut Http1Reader<S>,
) -> Result<Option<(Method, Uri, Version, String, HeaderMap)>, Http1Error> {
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
    Ok(Some((method, uri, version, host, headers)))
}

async fn request_from_parts<S: AsyncRead + Unpin>(
    reader: &mut Http1Reader<S>,
    method: Method,
    uri: Uri,
    version: Version,
    host: String,
    headers: HeaderMap,
) -> Result<HttpRequest, Http1Error> {
    let body = read_body(reader, &headers, None).await?;
    let mut request = HttpRequest::new(method, uri);
    request.version = version;
    request.headers = headers;
    request.host = host;
    request.body = body.body;
    request.chunked = body.chunked;
    request.trailers = body.trailers;
    Ok(request)
}

/// Reads one HTTP request (or `None` when the connection ended cleanly).
pub async fn read_request<S: AsyncRead + Unpin>(
    reader: &mut Http1Reader<S>,
) -> Result<Option<HttpRequest>, Http1Error> {
    let Some((method, uri, version, host, headers)) = read_request_head_parts(reader).await? else {
        return Ok(None);
    };
    Ok(Some(
        request_from_parts(reader, method, uri, version, host, headers).await?,
    ))
}

/// Reads one HTTP request, answering `Expect: 100-continue` before reading the
/// body (Go's `http.Server`/`Transport` do this; without it a client that
/// waits for the interim response would deadlock the proxy).
pub async fn read_request_with_continue<S, W>(
    reader: &mut Http1Reader<S>,
    writer: &mut W,
) -> Result<Option<HttpRequest>, Http1Error>
where
    S: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let Some((method, uri, version, host, headers)) = read_request_head_parts(reader).await? else {
        return Ok(None);
    };
    let expect_continue = headers
        .get(http::header::EXPECT)
        .and_then(|value| value.to_str().ok())
        .map(|value| {
            value
                .split(',')
                .any(|part| part.trim().eq_ignore_ascii_case("100-continue"))
        })
        .unwrap_or(false);
    let has_body = headers.contains_key(http::header::CONTENT_LENGTH)
        || headers.contains_key(http::header::TRANSFER_ENCODING);
    let mut headers = headers;
    if expect_continue && has_body {
        writer.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await?;
        writer.flush().await?;
        headers.remove(http::header::EXPECT);
    }
    Ok(Some(
        request_from_parts(reader, method, uri, version, host, headers).await?,
    ))
}

/// Reads one HTTP response.
pub async fn read_response<S: AsyncRead + Unpin>(
    reader: &mut Http1Reader<S>,
    is_head: bool,
) -> Result<HttpResponse, Http1Error> {
    let head = reader.read_head().await?;
    let (status, version, headers) = parse_response_head(&head)?;
    // A response to HEAD carries headers (including Content-Length) but no
    // body; reading it would block until the peer closes.
    let body = if is_head {
        BodyRead {
            body: None,
            chunked: false,
            trailers: HeaderMap::new(),
        }
    } else {
        read_body(reader, &headers, Some(status)).await?
    };
    let mut response = HttpResponse::new(status);
    response.version = version;
    response.headers = headers;
    response.body = body.body;
    response.chunked = body.chunked;
    response.trailers = body.trailers;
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

/// `textproto.CanonicalMIMEHeaderKey` for the names accepted by `http`.
/// `HeaderName::as_str` is always lowercase, so this only has to capitalize
/// the first letter and every letter after a hyphen.
fn canonical_header_name(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut upper = true;
    for ch in name.chars() {
        if ch == '-' {
            out.push(ch);
            upper = true;
        } else if upper {
            out.extend(ch.to_uppercase());
            upper = false;
        } else {
            out.extend(ch.to_lowercase());
        }
    }
    out
}

/// Go's `http.Header.writeSubset` sorts the canonical header names and writes
/// one line per value. The excluded names are handled by the caller.
fn sorted_header_lines(
    headers: &HeaderMap,
    excluded: &[http::header::HeaderName],
) -> Vec<(String, Vec<u8>)> {
    let mut lines = Vec::with_capacity(headers.len());
    for (name, value) in headers.iter() {
        if excluded.contains(name) {
            continue;
        }
        lines.push((canonical_header_name(name.as_str()), value.as_bytes().to_vec()));
    }
    lines.sort_by(|left, right| left.0.cmp(&right.0));
    lines
}

fn append_header(out: &mut Vec<u8>, name: &str, value: &[u8]) {
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(b": ");
    out.extend_from_slice(value);
    out.extend_from_slice(b"\r\n");
}

/// Serializes one HTTP request (synchronous variant of [`write_request`]).
///
/// The header order and canonical casing mirror Go's `http.Request.Write`:
/// `Host` first, then `User-Agent`, the framing header, then the remaining
/// headers sorted by canonical name.
pub fn serialize_request(request: &HttpRequest) -> Vec<u8> {
    let mut head = Vec::with_capacity(256);
    head.extend_from_slice(request.method.as_str().as_bytes());
    head.push(b' ');
    // CONNECT uses the authority-form target (`CONNECT host:port HTTP/1.1`).
    if request.method == Method::CONNECT && !request.host.is_empty() {
        head.extend_from_slice(request.host.as_bytes());
    } else {
        head.extend_from_slice(request.request_uri().as_bytes());
    }
    head.push(b' ');
    head.extend_from_slice(version_str(request.version).as_bytes());
    head.extend_from_slice(b"\r\n");

    if !request.host.is_empty() {
        append_header(&mut head, "Host", request.host.as_bytes());
    }
    if let Some(value) = request.headers.get(http::header::USER_AGENT) {
        if !value.is_empty() {
            append_header(&mut head, "User-Agent", value.as_bytes());
        }
    }

    let chunked = request.chunked || !request.trailers.is_empty();
    if chunked {
        append_header(&mut head, "Transfer-Encoding", b"chunked");
    } else if let Some(body) = &request.body {
        append_header(
            &mut head,
            "Content-Length",
            body.len().to_string().as_bytes(),
        );
    } else if request.headers.contains_key(http::header::CONTENT_LENGTH) {
        append_header(&mut head, "Content-Length", b"0");
    }

    let excluded = [
        http::header::HOST,
        http::header::USER_AGENT,
        http::header::CONTENT_LENGTH,
        http::header::TRANSFER_ENCODING,
        http::header::TRAILER,
    ];
    for (name, value) in sorted_header_lines(&request.headers, &excluded) {
        append_header(&mut head, &name, &value);
    }
    if chunked {
        append_trailer_names(&mut head, &request.trailers);
    }
    head.extend_from_slice(b"\r\n");
    if chunked {
        append_chunked_body(&mut head, request.body.as_deref(), &request.trailers);
    } else if let Some(body) = &request.body {
        head.extend_from_slice(body);
    }
    head
}

/// Writes one or more `Trailer:` header lines naming the trailing headers.
fn append_trailer_names(out: &mut Vec<u8>, trailers: &HeaderMap) {
    for name in trailers.keys() {
        out.extend_from_slice(b"Trailer: ");
        out.extend_from_slice(canonical_header_name(name.as_str()).as_bytes());
        out.extend_from_slice(b"\r\n");
    }
}

/// Writes a chunked body (including the final chunk and trailing headers).
fn append_chunked_body(out: &mut Vec<u8>, body: Option<&[u8]>, trailers: &HeaderMap) {
    if let Some(body) = body {
        if !body.is_empty() {
            out.extend_from_slice(format!("{:x}\r\n", body.len()).as_bytes());
            out.extend_from_slice(body);
            out.extend_from_slice(b"\r\n");
        }
    }
    out.extend_from_slice(b"0\r\n");
    for (name, value) in trailers.iter() {
        out.extend_from_slice(canonical_header_name(name.as_str()).as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(value.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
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

    let body_allowed = response_body_allowed(response.status);
    let chunked = (response.chunked || !response.trailers.is_empty()) && body_allowed;
    // `http.Response.Write` sorts the headers it was given. A parsed response
    // keeps a `Content-Length` for HEAD (and no body), so preserve the original
    // value instead of replacing it with zero.
    let excluded = [
        http::header::CONTENT_LENGTH,
        http::header::TRANSFER_ENCODING,
        http::header::TRAILER,
    ];
    for (name, value) in sorted_header_lines(&response.headers, &excluded) {
        append_header(&mut head, &name, &value);
    }
    if chunked {
        append_header(&mut head, "Transfer-Encoding", b"chunked");
        append_trailer_names(&mut head, &response.trailers);
    } else if let Some(body) = &response.body {
        append_header(
            &mut head,
            "Content-Length",
            body.len().to_string().as_bytes(),
        );
    } else if let Some(value) = response.headers.get(http::header::CONTENT_LENGTH) {
        append_header(&mut head, "Content-Length", value.as_bytes());
    } else if body_allowed {
        append_header(&mut head, "Content-Length", b"0");
    }
    head.extend_from_slice(b"\r\n");
    if chunked {
        append_chunked_body(&mut head, response.body.as_deref(), &response.trailers);
    } else if let Some(body) = &response.body {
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
    let mut headers = [httparse::EMPTY_HEADER; 256];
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

    // RFC 7230: duplicate Host or Content-Length headers are invalid.
    if header_map.get_all(http::header::HOST).iter().count() > 1 {
        return Err(Http1Error::Parse("duplicate Host header".to_string()));
    }
    if header_map
        .get_all(http::header::CONTENT_LENGTH)
        .iter()
        .count()
        > 1
    {
        return Err(Http1Error::Parse(
            "multiple Content-Length headers".to_string(),
        ));
    }

    let header_host = header_map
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
    // Go uses the request-target authority for absolute-form requests and the
    // Host header only for origin-form requests.
    let host = if !authority.is_empty() {
        authority
    } else {
        header_host
    };

    Ok((method, uri, version, host, header_map))
}

fn parse_response_head(head: &[u8]) -> Result<(StatusCode, Version, HeaderMap), Http1Error> {
    let mut headers = [httparse::EMPTY_HEADER; 256];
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
    if header_map
        .get_all(http::header::CONTENT_LENGTH)
        .iter()
        .count()
        > 1
    {
        return Err(Http1Error::Parse(
            "multiple Content-Length headers".to_string(),
        ));
    }

    Ok((status, version, header_map))
}

/// One parsed message body plus its framing information.
struct BodyRead {
    body: Option<Vec<u8>>,
    chunked: bool,
    trailers: HeaderMap,
}

async fn read_body<S: AsyncRead + Unpin>(
    reader: &mut Http1Reader<S>,
    headers: &HeaderMap,
    status: Option<StatusCode>,
) -> Result<BodyRead, Http1Error> {
    let mut result = BodyRead {
        body: None,
        chunked: false,
        trailers: HeaderMap::new(),
    };
    if let Some(status) = status {
        if !response_body_allowed(status) {
            return Ok(result);
        }
    }

    if let Some(encoding) = headers.get(http::header::TRANSFER_ENCODING) {
        let encoding = encoding.to_str().unwrap_or("").to_ascii_lowercase();
        if encoding
            .split(',')
            .any(|part| part.trim().eq_ignore_ascii_case("chunked"))
        {
            let (body, trailers) = reader.read_chunked().await?;
            result.body = Some(body);
            result.chunked = true;
            result.trailers = trailers;
            return Ok(result);
        }
        return Err(Http1Error::UnsupportedTransferEncoding(encoding));
    }

    if let Some(length) = headers.get(http::header::CONTENT_LENGTH) {
        let length = length
            .to_str()
            .ok()
            .and_then(|value| value.trim().parse::<usize>().ok())
            .ok_or_else(|| Http1Error::Parse("invalid Content-Length".to_string()))?;
        if length > MAX_BODY_BYTES {
            return Err(Http1Error::BodyTooLarge);
        }
        if length == 0 {
            return Ok(result);
        }
        result.body = Some(reader.read_exact_bytes(length).await?);
        return Ok(result);
    }

    match status {
        // Requests without framing have no body.
        None => Ok(result),
        // Responses without framing are delimited by the connection close.
        Some(_) => {
            let body = reader.read_to_end().await?;
            if body.len() > MAX_BODY_BYTES {
                return Err(Http1Error::BodyTooLarge);
            }
            result.body = Some(body);
            Ok(result)
        }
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
