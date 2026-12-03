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
//! * [`write_request`] / [`write_response`] — serialize a message with the
//!   same framing and sanitization rules as Go's `Request.Write` /
//!   `Response.Write` (the body is buffered).
//!
//! The parser intentionally mirrors the permissive/strict edges of Go's
//! `net/http`: nonstandard request-line versions are accepted and requests are
//! always re-serialized as HTTP/1.1, obsolete header folding is accepted, and
//! transfer-encoding/content-length handling follows `net/http/transfer.go`.

use std::io;
use std::str::FromStr;

use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri, Version};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::metadata::{HttpRequest, HttpResponse};

/// Maximum size of a message head (start line + headers) that
/// [`Http1Reader::with_max_head_bytes`] is normally configured with. The base
/// (NFQUEUE) reader follows Go's `http.ReadRequest` and has no built-in cap;
/// the HTTP proxy server should call [`Http1Reader::with_max_head_bytes`] with
/// this value to mirror `net/http.Server`'s `DefaultMaxHeaderBytes`.
pub const MAX_HEADER_BYTES: usize = 1024 * 1024;
/// Cap on a buffered message body (the Go implementation streams bodies; the
/// Rust port buffers them, so an attacker-supplied Content-Length must not be
/// able to allocate without bound).
pub const MAX_BODY_BYTES: usize = 64 * 1024 * 1024;

/// Go's `net/http/internal.maxLineLength`.
const CHUNK_LINE_BYTES: usize = 4096;
/// Go's `chunkedReader` excess-overhead limit.
const CHUNK_OVERHEAD_LIMIT: i64 = 16 * 1024;
/// Go limits a chunked trailer block to what fits in the reader's buffer
/// (`seeUpcomingDoubleCRLF`); UA3F's Go servers use a 16 KiB bufio reader.
const MAX_TRAILER_BYTES: usize = 16 * 1024;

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
    max_head_bytes: usize,
}

impl<S> Http1Reader<S> {
    pub fn new(inner: S) -> Self {
        Self {
            inner,
            buf: Vec::new(),
            pos: 0,
            eof: false,
            // `http.ReadRequest`/`ReadResponse` have no head cap; the base
            // server path must accept arbitrarily large heads like Go.
            max_head_bytes: usize::MAX,
        }
    }

    /// Sets the maximum accepted head size (start line + headers), matching
    /// `net/http.Server`'s `DefaultMaxHeaderBytes`. HTTP proxy mode should use
    /// [`MAX_HEADER_BYTES`]; the base path should leave the default.
    pub fn with_max_head_bytes(mut self, max: usize) -> Self {
        self.max_head_bytes = max;
        self
    }

    /// Runtime variant of [`Self::with_max_head_bytes`].
    pub fn set_max_head_bytes(&mut self, max: usize) {
        self.max_head_bytes = max;
    }

    /// Current head-size limit (`usize::MAX` when unlimited).
    pub fn max_head_bytes(&self) -> usize {
        self.max_head_bytes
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

    /// Reads one CRLF-terminated line for chunked framing: bare LF and stray CR
    /// bytes are rejected exactly like Go's `readChunkLine`.
    async fn read_chunk_line(&mut self, max_content: usize) -> Result<Vec<u8>, Http1Error> {
        loop {
            if let Some(lf) = self.buffered().iter().position(|&byte| byte == b'\n') {
                let buffered = self.buffered();
                if lf == 0 || buffered[lf - 1] != b'\r' {
                    return Err(Http1Error::InvalidChunked(
                        "chunked line ends with bare LF".to_string(),
                    ));
                }
                let content_len = lf - 1;
                if content_len > max_content {
                    return Err(Http1Error::InvalidChunked(
                        "chunked line too long".to_string(),
                    ));
                }
                if buffered[..content_len].contains(&b'\r') {
                    return Err(Http1Error::InvalidChunked(
                        "invalid CR in chunked line".to_string(),
                    ));
                }
                let line = buffered[..content_len].to_vec();
                self.consume(lf + 1);
                return Ok(line);
            }
            if self.buffered_len() > max_content + 2 {
                return Err(Http1Error::InvalidChunked(
                    "chunked line too long".to_string(),
                ));
            }
            if self.fill().await? == 0 {
                return Err(Http1Error::Eof);
            }
        }
    }

    /// Reads a message head (start line + headers) and returns it with CRLF
    /// line endings.
    ///
    /// Go's `net/textproto` accepts bare LF line endings, so the header block
    /// may end with `\n\n` or a mixture of `\n` and `\r\n` terminators. The raw
    /// bytes are consumed up to the terminator and normalized to CRLF for the
    /// parsers below.
    pub async fn read_head(&mut self) -> Result<Vec<u8>, Http1Error> {
        loop {
            if let Some(end) = find_head_terminator(self.buffered()) {
                if end > self.max_head_bytes {
                    return Err(Http1Error::HeadersTooLarge(self.max_head_bytes));
                }
                let head = normalize_line_endings(&self.buffered()[..end]);
                self.consume(end);
                return Ok(head);
            }
            if self.buffered_len() > self.max_head_bytes {
                return Err(Http1Error::HeadersTooLarge(self.max_head_bytes));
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
        self.read_chunked_with_trailers(HeaderMap::new()).await
    }

    /// Reads a chunked body, merging the actual trailing header values into
    /// the declared `Trailer` names (`fixTrailer` + `readTrailer` semantics).
    pub async fn read_chunked_with_trailers(
        &mut self,
        trailers: HeaderMap,
    ) -> Result<(Vec<u8>, HeaderMap), Http1Error> {
        let mut out = Vec::new();
        let mut excess: i64 = 0;
        loop {
            let line = self.read_chunk_line(CHUNK_LINE_BYTES - 2).await?;
            excess = excess.saturating_add(line.len() as i64 + 2);
            // Go trims trailing OWS *before* removing the chunk extension, so
            // "5 ;x=y" leaves a space in the size and is rejected.
            let trimmed = trim_ows_end(&line);
            let size_part = match trimmed.iter().position(|&byte| byte == b';') {
                Some(index) => &trimmed[..index],
                None => trimmed,
            };
            let size = parse_chunk_size(size_part)?;
            let size_i64 = i64::try_from(size).unwrap_or(i64::MAX);
            excess = excess
                .saturating_sub(16 + size_i64.saturating_mul(2))
                .max(0);
            if excess > CHUNK_OVERHEAD_LIMIT {
                return Err(Http1Error::InvalidChunked(
                    "chunked encoding contains too much non-data".to_string(),
                ));
            }
            if size == 0 {
                return self.read_trailers(trailers, out).await;
            }
            if size > MAX_BODY_BYTES as u64
                || out.len().saturating_add(size as usize) > MAX_BODY_BYTES
            {
                return Err(Http1Error::BodyTooLarge);
            }
            out.extend_from_slice(&self.read_exact_bytes(size as usize).await?);
            let terminator = self.read_exact_bytes(2).await?;
            if terminator != b"\r\n" {
                return Err(Http1Error::InvalidChunked(
                    "malformed chunked encoding".to_string(),
                ));
            }
        }
    }

    async fn read_trailers(
        &mut self,
        mut trailers: HeaderMap,
        body: Vec<u8>,
    ) -> Result<(Vec<u8>, HeaderMap), Http1Error> {
        let mut actual = HeaderMap::new();
        let mut bytes_read = 0usize;
        loop {
            let line = self.read_chunk_line(CHUNK_LINE_BYTES - 2).await?;
            bytes_read = bytes_read.saturating_add(line.len() + 2);
            if bytes_read > MAX_TRAILER_BYTES {
                return Err(Http1Error::InvalidChunked(
                    "suspiciously long trailer after chunked body".to_string(),
                ));
            }
            if line.is_empty() {
                break;
            }
            let Some(colon) = line.iter().position(|&byte| byte == b':') else {
                return Err(Http1Error::Parse("malformed trailer line".to_string()));
            };
            let name = HeaderName::from_bytes(trim_ows(&line[..colon]))
                .map_err(|error| Http1Error::Parse(format!("invalid trailer name: {error}")))?;
            if is_forbidden_trailer_name(&name) {
                return Err(Http1Error::Parse(format!("bad trailer key: {name}")));
            }
            let value = HeaderValue::from_bytes(trim_ows(&line[colon + 1..]))
                .map_err(|error| Http1Error::Parse(format!("invalid trailer value: {error}")))?;
            actual.append(name, value);
        }

        // Declared names keep their (empty) entries; actual values replace the
        // placeholders and undeclared actual names are added (Go's maps.Copy).
        let names: Vec<HeaderName> = actual.keys().cloned().collect();
        for name in names {
            trailers.remove(&name);
            for value in actual.get_all(&name).iter() {
                trailers.append(name.clone(), value.clone());
            }
        }
        Ok((body, trailers))
    }

    /// Reads until end of stream.
    pub async fn read_to_end(&mut self) -> Result<Vec<u8>, Http1Error> {
        self.read_to_end_bounded(usize::MAX).await
    }

    /// Reads until end of stream, refusing to grow the result beyond `max`
    /// bytes. The limit is checked **before** each extension, so a malicious
    /// endless stream fails with [`Http1Error::BodyTooLarge`] without an
    /// unbounded allocation.
    pub async fn read_to_end_bounded(&mut self, max: usize) -> Result<Vec<u8>, Http1Error> {
        let mut out = Vec::new();
        loop {
            if self.buffered_len() > 0 {
                let available = self.buffered_len();
                let remaining = max.saturating_sub(out.len());
                if available > remaining {
                    return Err(Http1Error::BodyTooLarge);
                }
                let buffered = self.buffered().to_vec();
                out.extend_from_slice(&buffered);
                self.consume(buffered.len());
            }
            let read = self.fill().await?;
            if read == 0 {
                return Ok(out);
            }
            if out.len().saturating_add(read) > max {
                return Err(Http1Error::BodyTooLarge);
            }
        }
    }
}

struct RequestHead {
    method: Method,
    uri: Uri,
    version: Version,
    major: u8,
    minor: u8,
    host: String,
    headers: HeaderMap,
}

struct ResponseHead {
    status: StatusCode,
    status_text: String,
    version: Version,
    major: u8,
    minor: u8,
    headers: HeaderMap,
}

/// How the body of a parsed HTTP/1.x message is delimited on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyFraming {
    /// No body framing header (no body, or a bodyless status/HEAD response).
    None,
    /// Exactly this many bytes follow the head.
    ContentLength(u64),
    /// Raw chunked transfer encoding, including the final chunk and trailers.
    Chunked,
    /// The body runs until the peer closes the connection.
    CloseDelimited,
}

/// Body framing derived from the message headers (`net/http/transfer.go`).
///
/// A head can be parsed with [`read_request_head`]/[`read_response_head`]
/// without consuming the body. The plan then drives either the buffered
/// [`BodyPlan::read_buffered`] path (used when a body rule may modify the
/// message) or the streaming [`BodyPlan::stream`] path (pass-through).
#[derive(Debug, Clone)]
pub struct BodyPlan {
    /// Wire framing of the body.
    pub framing: BodyFraming,
    /// Whether the message may carry a body at all (false for HEAD and
    /// 1xx/204/304 responses).
    pub body_allowed: bool,
    /// The message answers a HEAD request.
    pub is_head: bool,
    /// Declared chunked trailer names, seeded with empty values.
    pub trailers: HeaderMap,
    /// `http.Request.Close` / `http.Response.Close`.
    pub close: bool,
    /// The body is delimited by connection close.
    pub close_delimited: bool,
}

impl BodyPlan {
    /// Whether the body uses chunked framing.
    pub fn chunked(&self) -> bool {
        matches!(self.framing, BodyFraming::Chunked)
    }

    /// Whether a body is framed on the wire (a HEAD/bodyless message has
    /// none even when the headers advertise a length).
    pub fn has_body(&self) -> bool {
        if self.is_head || !self.body_allowed {
            return false;
        }
        match self.framing {
            BodyFraming::ContentLength(length) => length > 0,
            BodyFraming::Chunked | BodyFraming::CloseDelimited => true,
            BodyFraming::None => false,
        }
    }

    /// Buffers the whole body (bounded by [`MAX_BODY_BYTES`]). Used by the
    /// rule paths that may inspect or replace the body.
    pub async fn read_buffered<S: AsyncRead + Unpin>(
        self,
        reader: &mut Http1Reader<S>,
    ) -> Result<BufferedBody, Http1Error> {
        let mut result = BufferedBody {
            body: None,
            chunked: matches!(self.framing, BodyFraming::Chunked),
            trailers: self.trailers.clone(),
            close: self.close,
            close_delimited: self.close_delimited,
        };
        if self.is_head || !self.body_allowed {
            return Ok(result);
        }
        match self.framing {
            BodyFraming::Chunked => {
                let (body, trailers) = reader.read_chunked_with_trailers(self.trailers).await?;
                result.body = Some(body);
                result.trailers = trailers;
            }
            BodyFraming::ContentLength(0) | BodyFraming::None => {}
            BodyFraming::ContentLength(length) => {
                let length = usize::try_from(length).map_err(|_| Http1Error::BodyTooLarge)?;
                if length > MAX_BODY_BYTES {
                    return Err(Http1Error::BodyTooLarge);
                }
                result.body = Some(reader.read_exact_bytes(length).await?);
            }
            BodyFraming::CloseDelimited => {
                result.body = Some(reader.read_to_end_bounded(MAX_BODY_BYTES).await?);
                result.close = true;
                result.close_delimited = true;
            }
        }
        Ok(result)
    }

    /// Streams the body without buffering it. Each call to
    /// [`BodyReader::next_chunk`] returns the next slice of wire bytes,
    /// preserving the original framing (chunk-size lines and trailers are
    /// copied verbatim).
    pub fn stream<'a, S>(self, reader: &'a mut Http1Reader<S>) -> BodyReader<'a, S> {
        let state = if self.is_head
            || !self.body_allowed
            || matches!(self.framing, BodyFraming::None)
            || matches!(self.framing, BodyFraming::ContentLength(0))
        {
            BodyState::Done
        } else {
            match self.framing {
                BodyFraming::ContentLength(length) => BodyState::Remaining(length),
                BodyFraming::Chunked => BodyState::ChunkSize,
                BodyFraming::CloseDelimited => BodyState::UntilEof,
                BodyFraming::None => BodyState::Done,
            }
        };
        BodyReader {
            reader,
            state,
            excess: 0,
        }
    }
}

/// Body bytes materialised by [`BodyPlan::read_buffered`].
#[derive(Debug, Clone)]
pub struct BufferedBody {
    pub body: Option<Vec<u8>>,
    pub chunked: bool,
    pub trailers: HeaderMap,
    pub close: bool,
    pub close_delimited: bool,
}

enum BodyState {
    Done,
    Remaining(u64),
    ChunkSize,
    ChunkData(u64),
    ChunkCrlf,
    Trailers { bytes_read: usize },
    UntilEof,
}

/// Incremental body reader that preserves the incoming wire framing.
///
/// The returned byte slices can be written to the peer verbatim: a chunked
/// body keeps its original chunk-size lines and trailers, a Content-Length
/// body yields exactly that many bytes, and a close-delimited body yields
/// bytes until EOF.
pub struct BodyReader<'a, S> {
    reader: &'a mut Http1Reader<S>,
    state: BodyState,
    excess: i64,
}

impl<S: AsyncRead + Unpin> BodyReader<'_, S> {
    /// Returns the next slice of body bytes, or `None` when the body is
    /// complete. `Ok(Some(bytes))` is always non-empty.
    pub async fn next_chunk(&mut self) -> Result<Option<Vec<u8>>, Http1Error> {
        loop {
            match self.state {
                BodyState::Done => return Ok(None),
                BodyState::Remaining(remaining) => {
                    if remaining == 0 {
                        self.state = BodyState::Done;
                        return Ok(None);
                    }
                    let take = remaining.min(16 * 1024) as usize;
                    let chunk = self.reader.read_exact_bytes(take).await?;
                    let remaining = remaining - chunk.len() as u64;
                    if remaining == 0 {
                        self.state = BodyState::Done;
                    } else {
                        self.state = BodyState::Remaining(remaining);
                    }
                    return Ok(Some(chunk));
                }
                BodyState::ChunkSize => {
                    let line = self.reader.read_chunk_line(CHUNK_LINE_BYTES - 2).await?;
                    self.excess = self.excess.saturating_add(line.len() as i64 + 2);
                    let trimmed = trim_ows_end(&line);
                    let size_part = match trimmed.iter().position(|&byte| byte == b';') {
                        Some(index) => &trimmed[..index],
                        None => trimmed,
                    };
                    let size = parse_chunk_size(size_part)?;
                    let size_i64 = i64::try_from(size).unwrap_or(i64::MAX);
                    self.excess = self
                        .excess
                        .saturating_sub(16 + size_i64.saturating_mul(2))
                        .max(0);
                    if self.excess > CHUNK_OVERHEAD_LIMIT {
                        return Err(Http1Error::InvalidChunked(
                            "chunked encoding contains too much non-data".to_string(),
                        ));
                    }
                    let mut raw = line;
                    raw.extend_from_slice(b"\r\n");
                    if size == 0 {
                        self.state = BodyState::Trailers { bytes_read: 0 };
                    } else {
                        self.state = BodyState::ChunkData(size);
                    }
                    return Ok(Some(raw));
                }
                BodyState::ChunkData(remaining) => {
                    let take = remaining.min(16 * 1024) as usize;
                    let chunk = self.reader.read_exact_bytes(take).await?;
                    let remaining = remaining - chunk.len() as u64;
                    if remaining == 0 {
                        self.state = BodyState::ChunkCrlf;
                    } else {
                        self.state = BodyState::ChunkData(remaining);
                    }
                    return Ok(Some(chunk));
                }
                BodyState::ChunkCrlf => {
                    let terminator = self.reader.read_exact_bytes(2).await?;
                    if terminator != b"\r\n" {
                        return Err(Http1Error::InvalidChunked(
                            "malformed chunked encoding".to_string(),
                        ));
                    }
                    self.state = BodyState::ChunkSize;
                    return Ok(Some(terminator));
                }
                BodyState::Trailers { mut bytes_read } => {
                    let line = self.reader.read_chunk_line(CHUNK_LINE_BYTES - 2).await?;
                    bytes_read = bytes_read.saturating_add(line.len() + 2);
                    if bytes_read > MAX_TRAILER_BYTES {
                        return Err(Http1Error::InvalidChunked(
                            "suspiciously long trailer after chunked body".to_string(),
                        ));
                    }
                    if line.is_empty() {
                        self.state = BodyState::Done;
                        return Ok(Some(b"\r\n".to_vec()));
                    }
                    if let Some(colon) = line.iter().position(|&byte| byte == b':') {
                        let name =
                            HeaderName::from_bytes(trim_ows(&line[..colon])).map_err(|error| {
                                Http1Error::Parse(format!("invalid trailer name: {error}"))
                            })?;
                        if is_forbidden_trailer_name(&name) {
                            return Err(Http1Error::Parse(format!("bad trailer key: {name}")));
                        }
                        HeaderValue::from_bytes(trim_ows(&line[colon + 1..])).map_err(|error| {
                            Http1Error::Parse(format!("invalid trailer value: {error}"))
                        })?;
                    } else {
                        return Err(Http1Error::Parse("malformed trailer line".to_string()));
                    }
                    self.state = BodyState::Trailers { bytes_read };
                    let mut raw = line;
                    raw.extend_from_slice(b"\r\n");
                    return Ok(Some(raw));
                }
                BodyState::UntilEof => {
                    if self.reader.buffered_len() > 0 {
                        let buffered = self.reader.buffered().to_vec();
                        self.reader.consume(buffered.len());
                        return Ok(Some(buffered));
                    }
                    if self.reader.fill().await? == 0 {
                        self.state = BodyState::Done;
                        return Ok(None);
                    }
                }
            }
        }
    }

    /// Writes the whole body to `writer`, flushing after every slice.
    pub async fn copy_to<W: AsyncWrite + Unpin>(
        &mut self,
        writer: &mut W,
    ) -> Result<(), Http1Error> {
        while let Some(chunk) = self.next_chunk().await? {
            writer.write_all(&chunk).await?;
            writer.flush().await?;
        }
        Ok(())
    }
}

/// Reads one request head (or `None` when the connection ended cleanly).
async fn read_request_head_parts<S: AsyncRead + Unpin>(
    reader: &mut Http1Reader<S>,
) -> Result<Option<RequestHead>, Http1Error> {
    if reader.buffered_len() == 0 && reader.fill().await? == 0 {
        return Ok(None);
    }
    // Deliberately no leading-CRLF skip: Go's `http.ReadRequest` rejects a
    // stray CRLF before the request line.
    let head = reader.read_head().await?;
    Ok(Some(parse_request_head(&head)?))
}

fn request_from_head(head: RequestHead, headers: HeaderMap) -> HttpRequest {
    let RequestHead {
        method,
        uri,
        version,
        host,
        ..
    } = head;
    let mut request = HttpRequest::new(method, uri);
    request.version = version;
    request.headers = headers;
    request.host = host;
    request
}

async fn request_from_parts<S: AsyncRead + Unpin>(
    reader: &mut Http1Reader<S>,
    head: RequestHead,
) -> Result<HttpRequest, Http1Error> {
    let major = head.major;
    let minor = head.minor;
    let mut head = head;
    let mut headers = std::mem::take(&mut head.headers);
    let plan = prepare_headers(&mut headers, false, None, false, major, minor)?;
    let mut request = request_from_head(head, headers);
    let body = plan.clone().read_buffered(reader).await?;
    request.body = body.body;
    request.chunked = body.chunked;
    request.trailers = body.trailers;
    request.close = body.close;
    Ok(request)
}

/// Reads one HTTP request (or `None` when the connection ended cleanly).
pub async fn read_request<S: AsyncRead + Unpin>(
    reader: &mut Http1Reader<S>,
) -> Result<Option<HttpRequest>, Http1Error> {
    let Some(head) = read_request_head_parts(reader).await? else {
        return Ok(None);
    };
    Ok(Some(request_from_parts(reader, head).await?))
}

/// Reads one request head without consuming its body and returns the body
/// plan. Used for streaming pass-through and `Expect: 100-continue`.
pub async fn read_request_head<S: AsyncRead + Unpin>(
    reader: &mut Http1Reader<S>,
) -> Result<Option<(HttpRequest, BodyPlan)>, Http1Error> {
    let Some(head) = read_request_head_parts(reader).await? else {
        return Ok(None);
    };
    let major = head.major;
    let minor = head.minor;
    let mut head = head;
    let mut headers = std::mem::take(&mut head.headers);
    let plan = prepare_headers(&mut headers, false, None, false, major, minor)?;
    let mut request = request_from_head(head, headers);
    request.chunked = plan.chunked();
    request.trailers = plan.trailers.clone();
    request.close = plan.close;
    Ok(Some((request, plan)))
}

/// Reads one response head without consuming its body and returns the body
/// plan.
pub async fn read_response_head<S: AsyncRead + Unpin>(
    reader: &mut Http1Reader<S>,
    is_head: bool,
) -> Result<(HttpResponse, BodyPlan), Http1Error> {
    let head = reader.read_head().await?;
    let ResponseHead {
        status,
        status_text,
        version,
        major,
        minor,
        mut headers,
    } = parse_response_head(&head)?;
    let plan = prepare_headers(&mut headers, true, Some(status), is_head, major, minor)?;
    let mut response = HttpResponse::new(status);
    response.status_text = status_text;
    response.version = version;
    response.headers = headers;
    response.chunked = plan.chunked();
    response.trailers = plan.trailers.clone();
    response.close = plan.close;
    response.close_delimited = plan.close_delimited;
    response.is_head = is_head;
    Ok((response, plan))
}

/// Reads one HTTP response, including its buffered body.
pub async fn read_response<S: AsyncRead + Unpin>(
    reader: &mut Http1Reader<S>,
    is_head: bool,
) -> Result<HttpResponse, Http1Error> {
    let (mut response, plan) = read_response_head(reader, is_head).await?;
    let body = plan.read_buffered(reader).await?;
    response.body = body.body;
    response.chunked = body.chunked;
    response.trailers = body.trailers;
    response.close = body.close;
    response.close_delimited = body.close_delimited;
    Ok(response)
}

/// Answers `Expect: 100-continue` for an already parsed request head. Only
/// HTTP/1.1 messages with a framed body get an interim response; `Expect` is
/// removed so the upstream does not perform its own handshake.
pub fn should_send_continue(request: &HttpRequest, plan: &BodyPlan) -> bool {
    request.version == Version::HTTP_11
        && plan.has_body()
        && request
            .headers
            .get(http::header::EXPECT)
            .and_then(|value| value.to_str().ok())
            .map(|value| {
                value
                    .split(',')
                    .any(|part| part.trim().eq_ignore_ascii_case("100-continue"))
            })
            .unwrap_or(false)
}

/// Serialized `HTTP/1.1 100 Continue` interim response.
pub const CONTINUE_RESPONSE: &[u8] = b"HTTP/1.1 100 Continue\r\n\r\n";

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
    let Some((mut request, plan)) = read_request_head(reader).await? else {
        return Ok(None);
    };
    if should_send_continue(&request, &plan) {
        writer.write_all(CONTINUE_RESPONSE).await?;
        writer.flush().await?;
        request.headers.remove(http::header::EXPECT);
    }
    let body = plan.read_buffered(reader).await?;
    request.body = body.body;
    request.chunked = body.chunked;
    request.trailers = body.trailers;
    request.close = body.close;
    Ok(Some(request))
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
        lines.push((
            canonical_header_name(name.as_str()),
            value.as_bytes().to_vec(),
        ));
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

fn trim_ows(bytes: &[u8]) -> &[u8] {
    let mut start = 0;
    while start < bytes.len() && is_ows(bytes[start]) {
        start += 1;
    }
    let mut end = bytes.len();
    while end > start && is_ows(bytes[end - 1]) {
        end -= 1;
    }
    &bytes[start..end]
}

fn trim_ows_end(bytes: &[u8]) -> &[u8] {
    let mut end = bytes.len();
    while end > 0 && is_ows(bytes[end - 1]) {
        end -= 1;
    }
    &bytes[..end]
}

fn is_ows(byte: u8) -> bool {
    byte == b' ' || byte == b'\t'
}

fn header_value_has_token(value: &[u8], token: &str) -> bool {
    value
        .split(|&byte| byte == b',')
        .any(|part| trim_ows(part).eq_ignore_ascii_case(token.as_bytes()))
}

fn header_has_token(headers: &HeaderMap, name: &HeaderName, token: &str) -> bool {
    headers
        .get_all(name)
        .iter()
        .any(|value| header_value_has_token(value.as_bytes(), token))
}

/// Go's `shouldClose`.
fn should_close(major: u8, minor: u8, headers: &HeaderMap) -> bool {
    if major < 1 {
        return true;
    }
    let has_close = header_has_token(headers, &http::header::CONNECTION, "close");
    if major == 1 && minor == 0 {
        return has_close || !header_has_token(headers, &http::header::CONNECTION, "keep-alive");
    }
    has_close
}

/// Go's `fixPragmaCacheControl`: only the first value is inspected and it must
/// be exactly `no-cache`.
fn fix_pragma_cache_control(headers: &mut HeaderMap) {
    let Some(pragma) = headers.get(http::header::PRAGMA) else {
        return;
    };
    if trim_ows(pragma.as_bytes()) == b"no-cache"
        && !headers.contains_key(http::header::CACHE_CONTROL)
    {
        headers.insert(
            http::header::CACHE_CONTROL,
            HeaderValue::from_static("no-cache"),
        );
    }
}

fn is_forbidden_trailer_name(name: &HeaderName) -> bool {
    *name == http::header::TRANSFER_ENCODING
        || *name == http::header::TRAILER
        || *name == http::header::CONTENT_LENGTH
}

/// Go's `fixLength` Content-Length hardening: deduplicate identical values and
/// reject anything `strconv.ParseUint` would reject (signs, whitespace inside,
/// non-digits, overflow).
fn normalize_content_length(headers: &mut HeaderMap) -> Result<Option<u64>, Http1Error> {
    let raw: Vec<Vec<u8>> = headers
        .get_all(http::header::CONTENT_LENGTH)
        .iter()
        .map(|value| value.as_bytes().to_vec())
        .collect();
    let Some(first) = raw.first() else {
        return Ok(None);
    };
    let first_trimmed = trim_ows(first).to_vec();
    if raw.len() > 1 {
        for value in &raw[1..] {
            if trim_ows(value) != first_trimmed.as_slice() {
                return Err(Http1Error::Parse(
                    "message cannot contain multiple Content-Length headers".to_string(),
                ));
            }
        }
        headers.remove(http::header::CONTENT_LENGTH);
        headers.insert(
            http::header::CONTENT_LENGTH,
            HeaderValue::from_bytes(&first_trimmed)
                .map_err(|error| Http1Error::Parse(format!("invalid Content-Length: {error}")))?,
        );
    } else if first_trimmed.as_slice() != first.as_slice() {
        headers.insert(
            http::header::CONTENT_LENGTH,
            HeaderValue::from_bytes(&first_trimmed)
                .map_err(|error| Http1Error::Parse(format!("invalid Content-Length: {error}")))?,
        );
    }
    Ok(Some(parse_content_length_value(&first_trimmed)?))
}

fn parse_content_length_value(bytes: &[u8]) -> Result<u64, Http1Error> {
    if bytes.is_empty() {
        return Err(Http1Error::Parse(
            "invalid empty Content-Length".to_string(),
        ));
    }
    if !bytes.iter().all(u8::is_ascii_digit) {
        return Err(Http1Error::Parse(format!(
            "bad Content-Length {:?}",
            String::from_utf8_lossy(bytes)
        )));
    }
    let value = std::str::from_utf8(bytes)
        .map_err(|_| Http1Error::Parse("bad Content-Length".to_string()))?;
    let parsed = value
        .parse::<u64>()
        .map_err(|_| Http1Error::Parse(format!("bad Content-Length {value:?}")))?;
    if parsed > i64::MAX as u64 {
        return Err(Http1Error::Parse(format!("bad Content-Length {value:?}")));
    }
    Ok(parsed)
}

/// Go's `parseTransferEncoding`: delete the header, ignore it below HTTP/1.1,
/// and otherwise require exactly one `chunked` value.
fn parse_transfer_encoding(
    headers: &mut HeaderMap,
    at_least_http_11: bool,
) -> Result<bool, Http1Error> {
    let raw: Vec<Vec<u8>> = headers
        .get_all(http::header::TRANSFER_ENCODING)
        .iter()
        .map(|value| value.as_bytes().to_vec())
        .collect();
    if raw.is_empty() {
        return Ok(false);
    }
    headers.remove(http::header::TRANSFER_ENCODING);
    if !at_least_http_11 {
        return Ok(false);
    }
    if raw.len() != 1 {
        return Err(Http1Error::UnsupportedTransferEncoding(format!(
            "too many transfer encodings: {:?}",
            raw.iter()
                .map(|value| String::from_utf8_lossy(value).into_owned())
                .collect::<Vec<_>>()
        )));
    }
    let value = trim_ows(&raw[0]);
    if !value.eq_ignore_ascii_case(b"chunked") {
        return Err(Http1Error::UnsupportedTransferEncoding(
            String::from_utf8_lossy(value).into_owned(),
        ));
    }
    Ok(true)
}

/// Go's `fixTrailer`: only meaningful for chunked messages. Declared names are
/// seeded with empty values; forbidden names are rejected.
fn fix_trailer(headers: &mut HeaderMap, chunked: bool) -> Result<HeaderMap, Http1Error> {
    if !chunked {
        // Go leaves a non-chunked `Trailer` header in the map untouched.
        return Ok(HeaderMap::new());
    }
    let raw: Vec<Vec<u8>> = headers
        .get_all(http::header::TRAILER)
        .iter()
        .map(|value| value.as_bytes().to_vec())
        .collect();
    if raw.is_empty() {
        return Ok(HeaderMap::new());
    }
    headers.remove(http::header::TRAILER);
    let mut trailers = HeaderMap::new();
    for value in raw {
        for element in value.split(|&byte| byte == b',') {
            let element = trim_ows(element);
            if element.is_empty() {
                continue;
            }
            let name = HeaderName::from_bytes(element)
                .map_err(|error| Http1Error::Parse(format!("invalid trailer name: {error}")))?;
            if is_forbidden_trailer_name(&name) {
                return Err(Http1Error::Parse(format!("bad trailer key: {name}")));
            }
            trailers.insert(name, HeaderValue::from_static(""));
        }
    }
    Ok(trailers)
}

/// Applies Go's header sanitization and computes the body framing.
fn prepare_headers(
    headers: &mut HeaderMap,
    is_response: bool,
    status: Option<StatusCode>,
    is_head: bool,
    major: u8,
    minor: u8,
) -> Result<BodyPlan, Http1Error> {
    fix_pragma_cache_control(headers);
    let close = should_close(major, minor, headers);
    let content_length = normalize_content_length(headers)?;
    let at_least_http_11 = major > 1 || (major == 1 && minor >= 1);
    let chunked = parse_transfer_encoding(headers, at_least_http_11)?;

    let mut plan = BodyPlan {
        framing: BodyFraming::None,
        body_allowed: true,
        is_head,
        trailers: HeaderMap::new(),
        close,
        close_delimited: false,
    };

    if !is_response {
        if chunked {
            headers.remove(http::header::CONTENT_LENGTH);
            plan.framing = BodyFraming::Chunked;
            plan.trailers = fix_trailer(headers, true)?;
        } else if let Some(value) = content_length {
            plan.framing = BodyFraming::ContentLength(value);
        }
        return Ok(plan);
    }

    let status = status.expect("response status is always supplied");
    plan.body_allowed = response_body_allowed(status);
    if is_head {
        // `readTransfer` special-cases HEAD: Content-Length (if any) is
        // retained, and chunked framing is kept as declared.
        if chunked {
            plan.framing = BodyFraming::Chunked;
        } else if let Some(value) = content_length {
            plan.framing = BodyFraming::ContentLength(value);
        }
        plan.trailers = fix_trailer(headers, chunked)?;
        return Ok(plan);
    }
    if !plan.body_allowed {
        // 1xx/204/304: fixLength returns before the chunked CL deletion, so a
        // Content-Length header stays in the map (but is suppressed on write).
        if chunked {
            plan.framing = BodyFraming::Chunked;
        }
        plan.trailers = fix_trailer(headers, chunked)?;
        return Ok(plan);
    }
    if chunked {
        headers.remove(http::header::CONTENT_LENGTH);
        plan.framing = BodyFraming::Chunked;
        plan.trailers = fix_trailer(headers, true)?;
        return Ok(plan);
    }
    if let Some(value) = content_length {
        plan.framing = BodyFraming::ContentLength(value);
        return Ok(plan);
    }
    // Response without Content-Length or chunked framing: close-delimited.
    plan.framing = BodyFraming::CloseDelimited;
    plan.close = true;
    plan.close_delimited = true;
    Ok(plan)
}

/// Serializes one HTTP request (synchronous variant of [`write_request`]).
///
/// The header order and canonical casing mirror Go's `http.Request.Write`:
/// `Host` first, then `User-Agent`, `Connection`/framing headers, then the
/// remaining headers sorted by canonical name. Requests are always written as
/// `HTTP/1.1`, regardless of the parsed version.
pub fn serialize_request(request: &HttpRequest) -> Vec<u8> {
    serialize_request_with_body(request, None)
}

/// Serializes only a request head, preserving the incoming body framing
/// described by `plan`. Used by the streaming pass-through paths; the body
/// bytes are copied separately by [`BodyPlan::stream`].
///
/// Unlike [`serialize_request`], a bodyless `GET` keeps no framing header and
/// a `Content-Length` from the wire is preserved instead of being recomputed
/// from a buffered body.
pub fn serialize_request_head(request: &HttpRequest, plan: &BodyPlan) -> Vec<u8> {
    serialize_request_with_body(request, Some(plan))
}

fn serialize_request_with_body(request: &HttpRequest, plan: Option<&BodyPlan>) -> Vec<u8> {
    let mut head = Vec::with_capacity(256);
    head.extend_from_slice(request.method.as_str().as_bytes());
    head.push(b' ');
    if request.method == Method::CONNECT {
        // CONNECT uses the origin-form path when one was supplied (e.g.
        // `CONNECT /rpc`); authority-form targets come from `host`.
        if !request.uri.path().is_empty() {
            head.extend_from_slice(request.request_uri().as_bytes());
        } else if !request.host.is_empty() {
            head.extend_from_slice(request.host.as_bytes());
        } else {
            head.extend_from_slice(request.request_uri().as_bytes());
        }
    } else {
        head.extend_from_slice(request.request_uri().as_bytes());
    }
    head.extend_from_slice(b" HTTP/1.1\r\n");

    // Go always writes a Host line, even when it is empty.
    append_header(&mut head, "Host", request.host.as_bytes());
    if let Some(value) = request.headers.get(http::header::USER_AGENT) {
        if !value.is_empty() {
            append_header(&mut head, "User-Agent", value.as_bytes());
        }
    }

    let (chunked, content_length, trailers) = match plan {
        None => {
            let chunked = request.chunked || !request.trailers.is_empty();
            (
                chunked,
                request_content_length(request, chunked),
                &request.trailers,
            )
        }
        Some(plan) => (
            plan.chunked(),
            plan_request_content_length(request, plan),
            &plan.trailers,
        ),
    };
    if request.close && !header_has_token(&request.headers, &http::header::CONNECTION, "close") {
        append_header(&mut head, "Connection", b"close");
    }
    if chunked {
        append_header(&mut head, "Transfer-Encoding", b"chunked");
    } else if let Some(length) = content_length {
        append_header(&mut head, "Content-Length", length.to_string().as_bytes());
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
        append_trailer_names(&mut head, trailers);
    }
    head.extend_from_slice(b"\r\n");
    if plan.is_none() {
        if chunked {
            append_chunked_body(&mut head, request.body.as_deref(), &request.trailers);
        } else if let Some(body) = &request.body {
            head.extend_from_slice(body);
        }
    }
    head
}

/// Go's `shouldSendContentLength` for a pass-through head: a non-zero length
/// is always forwarded; an explicit zero is only written for POST/PUT/PATCH.
fn plan_request_content_length(request: &HttpRequest, plan: &BodyPlan) -> Option<usize> {
    match plan.framing {
        BodyFraming::ContentLength(length) => {
            if length > 0 {
                usize::try_from(length).ok()
            } else if request.method == Method::POST
                || request.method == Method::PUT
                || request.method == Method::PATCH
            {
                Some(0)
            } else {
                None
            }
        }
        BodyFraming::None => {
            if request.method == Method::POST
                || request.method == Method::PUT
                || request.method == Method::PATCH
            {
                Some(0)
            } else {
                None
            }
        }
        BodyFraming::Chunked | BodyFraming::CloseDelimited => None,
    }
}

/// Go's `shouldSendContentLength` for buffered requests: a body always gets a
/// length, and bodyless POST/PUT/PATCH get an explicit zero.
fn request_content_length(request: &HttpRequest, chunked: bool) -> Option<usize> {
    if chunked {
        return None;
    }
    if let Some(body) = &request.body {
        return Some(body.len());
    }
    if request.method == Method::POST
        || request.method == Method::PUT
        || request.method == Method::PATCH
    {
        return Some(0);
    }
    None
}

/// Writes one sorted `Trailer: a,b` header line naming the trailing headers,
/// including declared-but-not-received names.
fn append_trailer_names(out: &mut Vec<u8>, trailers: &HeaderMap) {
    if trailers.is_empty() {
        return;
    }
    let mut names: Vec<String> = trailers
        .keys()
        .map(|name| canonical_header_name(name.as_str()))
        .collect();
    names.sort();
    names.dedup();
    out.extend_from_slice(b"Trailer: ");
    out.extend_from_slice(names.join(",").as_bytes());
    out.extend_from_slice(b"\r\n");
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
    let mut lines = Vec::new();
    for (name, value) in trailers.iter() {
        if value.is_empty() {
            // Declared-only trailer name; `Trailer:` already announced it.
            continue;
        }
        lines.push((
            canonical_header_name(name.as_str()),
            value.as_bytes().to_vec(),
        ));
    }
    lines.sort_by(|left, right| left.0.cmp(&right.0));
    for (name, value) in lines {
        append_header(out, &name, &value);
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

/// How a serialized response body is delimited.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResponseFraming {
    /// Content-Length, chunked transfer encoding, or no body, as appropriate.
    Auto,
    /// No framing headers. The caller must close the connection when the body
    /// ends (Go's `http.Response.Write` does this for decompressed bodies of
    /// unknown length).
    None,
}

/// Serializes one HTTP response (synchronous variant of [`write_response`]).
pub fn serialize_response(response: &HttpResponse) -> Vec<u8> {
    serialize_response_with_framing(response, ResponseFraming::Auto)
}

/// Serializes only a response head, preserving the incoming body framing
/// described by `plan`. The caller must copy the body bytes separately with
/// [`BodyPlan::stream`] (chunked bodies include their final chunk/trailers).
pub fn serialize_response_head(response: &HttpResponse, plan: &BodyPlan) -> Vec<u8> {
    let mut head = Vec::with_capacity(256);
    head.extend_from_slice(version_str(response.version).as_bytes());
    head.push(b' ');
    head.extend_from_slice(response.status.as_u16().to_string().as_bytes());
    head.push(b' ');
    head.extend_from_slice(response_status_text(response).as_bytes());
    head.extend_from_slice(b"\r\n");

    let body_allowed = response_body_allowed(response.status);
    let chunked = plan.chunked();
    let close = response.close || plan.close || plan.close_delimited;
    if close && !header_has_token(&response.headers, &http::header::CONNECTION, "close") {
        append_header(&mut head, "Connection", b"close");
    }

    if chunked {
        // Go keeps chunked framing for bodyless statuses and HEAD.
        append_header(&mut head, "Transfer-Encoding", b"chunked");
        append_trailer_names(&mut head, &plan.trailers);
    } else if !plan.close_delimited && !response.is_head && body_allowed {
        if let BodyFraming::ContentLength(length) = plan.framing {
            append_header(&mut head, "Content-Length", length.to_string().as_bytes());
        }
    } else if response.is_head {
        // Go preserves an upstream HEAD Content-Length, but never synthesizes
        // one when the response carried no framing.
        if let BodyFraming::ContentLength(length) = plan.framing {
            append_header(&mut head, "Content-Length", length.to_string().as_bytes());
        }
    }

    let excluded = [
        http::header::CONTENT_LENGTH,
        http::header::TRANSFER_ENCODING,
        http::header::TRAILER,
    ];
    for (name, value) in sorted_header_lines(&response.headers, &excluded) {
        append_header(&mut head, &name, &value);
    }
    head.extend_from_slice(b"\r\n");
    if chunked && !body_allowed && !response.is_head {
        // A bodyless status that declared chunked framing still ends with the
        // zero-length chunk (Go's Response.Write behavior).
        head.extend_from_slice(b"0\r\n\r\n");
    }
    head
}

/// Serializes one HTTP response with an explicit body framing.
pub fn serialize_response_with_framing(
    response: &HttpResponse,
    framing: ResponseFraming,
) -> Vec<u8> {
    let mut head = Vec::with_capacity(256);
    head.extend_from_slice(version_str(response.version).as_bytes());
    head.push(b' ');
    head.extend_from_slice(response.status.as_u16().to_string().as_bytes());
    head.push(b' ');
    head.extend_from_slice(response_status_text(response).as_bytes());
    head.extend_from_slice(b"\r\n");

    let body_allowed = response_body_allowed(response.status);
    let chunked = (response.chunked || !response.trailers.is_empty())
        && !response.close_delimited
        && framing == ResponseFraming::Auto;
    let close = response.close || response.close_delimited;
    if close && !header_has_token(&response.headers, &http::header::CONNECTION, "close") {
        append_header(&mut head, "Connection", b"close");
    }

    if framing == ResponseFraming::Auto {
        if chunked {
            // Go keeps chunked framing for bodyless statuses and HEAD.
            append_header(&mut head, "Transfer-Encoding", b"chunked");
            append_trailer_names(&mut head, &response.trailers);
        } else if response.close_delimited {
            // Close-delimited: no synthesized Content-Length.
        } else if response.is_head {
            // Go preserves an upstream HEAD Content-Length, but never
            // synthesizes one when the response carried no framing.
            if let Some(value) = response.headers.get(http::header::CONTENT_LENGTH) {
                append_header(&mut head, "Content-Length", trim_ows(value.as_bytes()));
            }
        } else if body_allowed {
            if let Some(body) = &response.body {
                append_header(
                    &mut head,
                    "Content-Length",
                    body.len().to_string().as_bytes(),
                );
            } else if let Some(value) = response.headers.get(http::header::CONTENT_LENGTH) {
                append_header(&mut head, "Content-Length", trim_ows(value.as_bytes()));
            } else {
                append_header(&mut head, "Content-Length", b"0");
            }
        }
    }

    let excluded = [
        http::header::CONTENT_LENGTH,
        http::header::TRANSFER_ENCODING,
        http::header::TRAILER,
    ];
    for (name, value) in sorted_header_lines(&response.headers, &excluded) {
        append_header(&mut head, &name, &value);
    }
    head.extend_from_slice(b"\r\n");

    if framing == ResponseFraming::None {
        if body_allowed && !response.is_head {
            if let Some(body) = &response.body {
                head.extend_from_slice(body);
            }
        }
        return head;
    }
    if chunked {
        if !response.is_head {
            append_chunked_body(&mut head, response.body.as_deref(), &response.trailers);
        }
    } else if body_allowed && !response.is_head {
        if let Some(body) = &response.body {
            head.extend_from_slice(body);
        }
    }
    head
}

/// Go's `Response.Write` status text: retain the upstream reason phrase, fall
/// back to the canonical reason, then to `status code N`.
fn response_status_text(response: &HttpResponse) -> String {
    let code = response.status.as_u16();
    if !response.status_text.is_empty() {
        let prefix = format!("{code} ");
        return response
            .status_text
            .strip_prefix(&prefix)
            .unwrap_or(&response.status_text)
            .to_string();
    }
    if let Some(reason) = response.status.canonical_reason() {
        return reason.to_string();
    }
    format!("status code {code}")
}

fn version_str(version: Version) -> &'static str {
    match version {
        Version::HTTP_09 => "HTTP/0.9",
        Version::HTTP_10 => "HTTP/1.0",
        Version::HTTP_2 => "HTTP/2.0",
        Version::HTTP_3 => "HTTP/3.0",
        _ => "HTTP/1.1",
    }
}

fn version_from_parts(major: u8, minor: u8) -> Version {
    match (major, minor) {
        (0, 9) => Version::HTTP_09,
        (1, 0) => Version::HTTP_10,
        (1, 1) => Version::HTTP_11,
        (2, _) => Version::HTTP_2,
        (3, _) => Version::HTTP_3,
        _ => Version::HTTP_11,
    }
}

/// Go's `ParseHTTPVersion`: exactly `HTTP/X.Y` (single decimal digits).
fn parse_http_version_token(token: &[u8]) -> Option<(u8, u8)> {
    if token.len() != 8 || &token[..5] != b"HTTP/" || token[6] != b'.' {
        return None;
    }
    if !token[5].is_ascii_digit() || !token[7].is_ascii_digit() {
        return None;
    }
    Some((token[5] - b'0', token[7] - b'0'))
}

/// Replaces the request-line version token with HTTP/1.1 (same length) so
/// `httparse` accepts versions Go accepts, and returns the parsed major/minor.
fn normalize_request_line(head: &[u8]) -> Result<(Vec<u8>, u8, u8), Http1Error> {
    let line_end = find_crlf(head)
        .ok_or_else(|| Http1Error::Parse("missing request line terminator".to_string()))?;
    let line = &head[..line_end];
    let first_space = line
        .iter()
        .position(|&byte| byte == b' ')
        .ok_or_else(|| Http1Error::Parse("malformed HTTP request".to_string()))?;
    let second_space = line[first_space + 1..]
        .iter()
        .position(|&byte| byte == b' ')
        .map(|index| first_space + 1 + index)
        .ok_or_else(|| Http1Error::Parse("malformed HTTP request".to_string()))?;
    let version_start = second_space + 1;
    let (major, minor) = parse_http_version_token(&line[version_start..]).ok_or_else(|| {
        Http1Error::Parse(format!(
            "malformed HTTP version {:?}",
            String::from_utf8_lossy(&line[version_start..])
        ))
    })?;
    let mut normalized = head.to_vec();
    normalized[version_start..line_end].copy_from_slice(b"HTTP/1.1");
    Ok((normalized, major, minor))
}

/// Replaces the response-line version token with HTTP/1.1 (same length).
fn normalize_response_line(head: &[u8]) -> Result<(Vec<u8>, u8, u8), Http1Error> {
    let line_end = find_crlf(head)
        .ok_or_else(|| Http1Error::Parse("missing status line terminator".to_string()))?;
    let line = &head[..line_end];
    let space = line
        .iter()
        .position(|&byte| byte == b' ')
        .ok_or_else(|| Http1Error::Parse("malformed HTTP response".to_string()))?;
    let (major, minor) = parse_http_version_token(&line[..space]).ok_or_else(|| {
        Http1Error::Parse(format!(
            "malformed HTTP version {:?}",
            String::from_utf8_lossy(&line[..space])
        ))
    })?;
    let mut normalized = head.to_vec();
    normalized[..space].copy_from_slice(b"HTTP/1.1");
    Ok((normalized, major, minor))
}

/// Pre-unfolds obsolete header continuation lines (leading SP/HTAB), joining
/// them with a single space like `net/textproto.ReadMIMEHeader`.
fn unfold_header_lines(head: &[u8]) -> Result<Vec<u8>, Http1Error> {
    let start_end = find_crlf(head)
        .ok_or_else(|| Http1Error::Parse("missing start line terminator".to_string()))?;
    let mut out = Vec::with_capacity(head.len());
    out.extend_from_slice(&head[..start_end + 2]);
    if head.len() < start_end + 4 {
        out.extend_from_slice(b"\r\n");
        return Ok(out);
    }
    let region = &head[start_end + 2..head.len() - 2];
    let mut current: Option<Vec<u8>> = None;
    let mut pos = 0;
    while pos < region.len() {
        let (line, next) = match find_crlf(&region[pos..]) {
            Some(index) => (&region[pos..pos + index], pos + index + 2),
            None => (&region[pos..], region.len()),
        };
        if line.starts_with(b" ") || line.starts_with(b"\t") {
            let Some(previous) = current.as_mut() else {
                return Err(Http1Error::Parse(
                    "malformed MIME header initial line".to_string(),
                ));
            };
            while previous.last().is_some_and(|byte| is_ows(*byte)) {
                previous.pop();
            }
            previous.push(b' ');
            previous.extend_from_slice(trim_ows(line));
        } else {
            if let Some(previous) = current.take() {
                out.extend_from_slice(&previous);
                out.extend_from_slice(b"\r\n");
            }
            current = Some(line.to_vec());
        }
        pos = next;
    }
    if let Some(previous) = current {
        out.extend_from_slice(&previous);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
    Ok(out)
}

/// Allocates enough header slots for the (unfolded) head: no fixed 256 cap.
fn header_slots(head: &[u8]) -> usize {
    head.iter()
        .filter(|&&byte| byte == b'\n')
        .count()
        .saturating_add(1)
        .max(1)
}

fn parse_request_head(head: &[u8]) -> Result<RequestHead, Http1Error> {
    let (normalized, major, minor) = normalize_request_line(head)?;
    let head = unfold_header_lines(&normalized)?;
    let mut headers = vec![httparse::EMPTY_HEADER; header_slots(&head)];
    let mut parsed = httparse::Request::new(&mut headers);
    match parsed.parse(&head) {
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
    let version = version_from_parts(major, minor);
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

    if header_map.get_all(http::header::HOST).iter().count() > 1 {
        return Err(Http1Error::Parse("duplicate Host header".to_string()));
    }

    let header_host = header_map
        .get(http::header::HOST)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
        .to_string();
    header_map.remove(http::header::HOST);

    let (uri, authority) = if method == Method::CONNECT {
        if path.starts_with('/') {
            // net/rpc-style CONNECT: an origin-form path with an independent
            // Host header.
            let uri = Uri::from_str(path).map_err(|error| {
                Http1Error::Parse(format!("invalid request target {path:?}: {error}"))
            })?;
            (uri, String::new())
        } else {
            // Authority-form CONNECT: the target is the URL host. Keep the URI
            // empty so the serializer can use the authority form.
            let target = format!("http://{path}");
            let parsed_uri = Uri::from_str(&target).map_err(|error| {
                Http1Error::Parse(format!("invalid CONNECT target {path:?}: {error}"))
            })?;
            let authority = parsed_uri
                .authority()
                .map(|authority| authority.as_str().to_string())
                .unwrap_or_default();
            // `http::Uri` has no `FromStr` representation for an empty URI, but
            // an empty `Parts` is valid and lets the serializer use the
            // authority form.
            let uri = Uri::from_parts(http::uri::Parts::default())
                .map_err(|error| Http1Error::Parse(format!("invalid CONNECT target: {error}")))?;
            (uri, authority)
        }
    } else {
        let uri = Uri::from_str(path).map_err(|error| {
            Http1Error::Parse(format!("invalid request target {path:?}: {error}"))
        })?;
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

    Ok(RequestHead {
        method,
        uri,
        version,
        major,
        minor,
        host,
        headers: header_map,
    })
}

fn parse_response_head(head: &[u8]) -> Result<ResponseHead, Http1Error> {
    let (normalized, major, minor) = normalize_response_line(head)?;
    let head = unfold_header_lines(&normalized)?;
    let mut headers = vec![httparse::EMPTY_HEADER; header_slots(&head)];
    let mut parsed = httparse::Response::new(&mut headers);
    match parsed.parse(&head) {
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
    let version = version_from_parts(major, minor);
    let status_text = parsed.reason.unwrap_or("").to_string();

    let mut header_map = HeaderMap::new();
    for header in parsed.headers.iter() {
        let name = HeaderName::from_bytes(header.name.as_bytes())
            .map_err(|error| Http1Error::Parse(format!("invalid header name: {error}")))?;
        let value = HeaderValue::from_bytes(header.value)
            .map_err(|error| Http1Error::Parse(format!("invalid header value: {error}")))?;
        header_map.append(name, value);
    }

    Ok(ResponseHead {
        status,
        status_text,
        version,
        major,
        minor,
        headers: header_map,
    })
}

/// Parses a chunk size: ASCII hex digits only (no sign), at most 16 digits.
fn parse_chunk_size(bytes: &[u8]) -> Result<u64, Http1Error> {
    if bytes.is_empty() {
        return Err(Http1Error::InvalidChunked(
            "empty hex number for chunk length".to_string(),
        ));
    }
    if bytes.len() > 16 {
        return Err(Http1Error::InvalidChunked(
            "http chunk length too large".to_string(),
        ));
    }
    let mut value = 0u64;
    for &byte in bytes {
        let digit = match byte {
            b'0'..=b'9' => byte - b'0',
            b'a'..=b'f' => byte - b'a' + 10,
            b'A'..=b'F' => byte - b'A' + 10,
            _ => {
                return Err(Http1Error::InvalidChunked(
                    "invalid byte in chunk length".to_string(),
                ))
            }
        };
        value = value
            .checked_mul(16)
            .and_then(|value| value.checked_add(u64::from(digit)))
            .ok_or_else(|| Http1Error::InvalidChunked("http chunk length too large".to_string()))?;
    }
    Ok(value)
}

/// Whether a response with this status may carry a body (`net/http` rules).
pub fn response_body_allowed(status: StatusCode) -> bool {
    let code = status.as_u16();
    !(code < 200 || code == 204 || code == 304)
}

fn find_crlf(haystack: &[u8]) -> Option<usize> {
    haystack.windows(2).position(|window| window == b"\r\n")
}

/// Returns the end (exclusive) of a message head: the first blank line
/// terminated by LF, CRLF, or a mixture of both.
fn find_head_terminator(haystack: &[u8]) -> Option<usize> {
    let mut line_start = 0;
    while line_start < haystack.len() {
        let lf = line_start
            + haystack[line_start..]
                .iter()
                .position(|&byte| byte == b'\n')?;
        let line_end = if lf > line_start && haystack[lf - 1] == b'\r' {
            lf - 1
        } else {
            lf
        };
        if line_end == line_start {
            return Some(lf + 1);
        }
        line_start = lf + 1;
    }
    None
}

/// Rewrites bare LF line endings as CRLF, leaving existing CRLF pairs intact.
fn normalize_line_endings(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    let mut index = 0;
    while index < raw.len() {
        match raw[index] {
            b'\r' if raw.get(index + 1) == Some(&b'\n') => {
                out.extend_from_slice(b"\r\n");
                index += 2;
            }
            b'\n' => {
                out.extend_from_slice(b"\r\n");
                index += 1;
            }
            byte => {
                out.push(byte);
                index += 1;
            }
        }
    }
    out
}
