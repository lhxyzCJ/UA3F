//! Port of `internal/common/metadata.go`: per-connection metadata handed to
//! the rule engine and rewriters.

use std::io::{self, Read, Write};
use std::sync::{Arc, Mutex};

use flate2::read::MultiGzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, Version};

use super::connlink::ConnLink;
use super::packet::Packet;
use crate::sniff::Protocol;

/// HTTP request carried by a [`Metadata`] value.
#[derive(Debug, Clone)]
pub struct HttpRequest {
    pub method: Method,
    pub uri: Uri,
    pub version: Version,
    pub headers: HeaderMap,
    /// Host header / authority (`http.Request.Host`).
    pub host: String,
    /// Request body; `None` means `http.NoBody`.
    pub body: Option<Vec<u8>>,
    /// `http.Request.RemoteAddr`.
    pub remote_addr: String,
    /// Whether the request arrived over TLS (`http.Request.TLS != nil`).
    pub tls: bool,
    /// Whether the body used chunked transfer encoding (`Request.TransferEncoding`).
    pub chunked: bool,
    /// Trailing headers from a chunked body (declared names are seeded with
    /// empty values, matching Go's `Request.Trailer`).
    pub trailers: http::HeaderMap,
    /// `http.Request.Close`: the connection must be closed after the response
    /// (`Connection: close`, or HTTP/1.0 without keep-alive).
    pub close: bool,
}

impl HttpRequest {
    pub fn new(method: Method, uri: Uri) -> Self {
        Self {
            method,
            uri,
            version: Version::HTTP_11,
            headers: HeaderMap::new(),
            host: String::new(),
            body: None,
            remote_addr: String::new(),
            tls: false,
            chunked: false,
            trailers: http::HeaderMap::new(),
            close: false,
        }
    }

    /// `http.Request.URL.RequestURI()`.
    pub fn request_uri(&self) -> String {
        match self.uri.path_and_query() {
            Some(path_and_query) => path_and_query.as_str().to_string(),
            None => "/".to_string(),
        }
    }
}

/// HTTP response carried by a [`Metadata`] value.
#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: StatusCode,
    /// Upstream status reason phrase (`http.Response.Status` text after the
    /// numeric code). Empty falls back to the canonical reason.
    pub status_text: String,
    pub version: Version,
    pub headers: HeaderMap,
    /// Response body; `None` means `http.NoBody`.
    pub body: Option<Vec<u8>>,
    /// Whether the body used chunked transfer encoding.
    pub chunked: bool,
    /// Trailing headers from a chunked body (declared names are seeded with
    /// empty values, matching Go's `Response.Trailer`).
    pub trailers: http::HeaderMap,
    /// `http.Response.Close`: the connection must be closed after writing.
    pub close: bool,
    /// The body runs to EOF (no `Content-Length`/`Transfer-Encoding`).
    pub close_delimited: bool,
    /// The response answers a HEAD request (body suppressed, framing headers
    /// preserved).
    pub is_head: bool,
}

impl HttpResponse {
    pub fn new(status: StatusCode) -> Self {
        Self {
            status,
            status_text: status.canonical_reason().unwrap_or("").to_string(),
            version: Version::HTTP_11,
            headers: HeaderMap::new(),
            body: None,
            chunked: false,
            trailers: http::HeaderMap::new(),
            close: false,
            close_delimited: false,
            is_head: false,
        }
    }
}

/// Per-connection metadata (`common.Metadata`).
#[derive(Debug)]
pub struct Metadata {
    pub conn_link: Option<Arc<ConnLink>>,
    pub request: Option<HttpRequest>,
    pub response: Option<HttpResponse>,
    pub packet: Option<Box<Packet>>,

    src_addr: String,
    dest_addr: Mutex<String>,
}

impl Default for Metadata {
    fn default() -> Self {
        Self::new()
    }
}

impl Metadata {
    pub fn new() -> Self {
        Self {
            conn_link: None,
            request: None,
            response: None,
            packet: None,
            src_addr: String::new(),
            dest_addr: Mutex::new(String::new()),
        }
    }

    /// Sets the request and invalidates the cached destination address.
    pub fn update_request(&mut self, request: HttpRequest) {
        self.request = Some(request);
        *self
            .dest_addr
            .get_mut()
            .unwrap_or_else(|error| error.into_inner()) = String::new();
    }

    /// Sets the response.
    pub fn update_response(&mut self, response: HttpResponse) {
        self.response = Some(response);
    }

    /// `Metadata.SrcAddr`.
    pub fn src_addr(&self) -> String {
        if let Some(conn_link) = &self.conn_link {
            return conn_link.l_addr.clone();
        }
        if let Some(request) = &self.request {
            return request.remote_addr.clone();
        }
        if let Some(packet) = &self.packet {
            return packet.src_addr.clone();
        }
        self.src_addr.clone()
    }

    /// `Metadata.DestPort`.
    pub fn dest_port(&self) -> String {
        // Go returns the ConnLink port unconditionally (even when empty) and
        // returns an empty string for requests with an explicit port.
        if let Some(conn_link) = &self.conn_link {
            return conn_link.r_port();
        }
        if let Some(request) = &self.request {
            // CONNECT authority-form targets are stored in `host` (the URI is
            // empty so the serializer can emit the authority form); Go's
            // `Request.URL.Port()` sees the same explicit port there.
            if request.method == Method::CONNECT && request.uri.path().is_empty() {
                let explicit_port = request
                    .host
                    .parse::<http::uri::Authority>()
                    .map(|authority| authority.port_u16().is_some())
                    .unwrap_or(false);
                if explicit_port {
                    return String::new();
                }
            }
            if request.uri.port_u16().is_none() {
                return if request.uri.scheme_str() == Some("https") {
                    "443".to_string()
                } else {
                    "80".to_string()
                };
            }
        }
        String::new()
    }

    /// `Metadata.DestAddr`, with the same caching behavior as the Go code.
    pub fn dest_addr(&self) -> String {
        {
            let cached = self
                .dest_addr
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            if !cached.is_empty() {
                return cached.clone();
            }
        }

        if self.request.is_some() {
            let mut dest = self
                .request
                .as_ref()
                .map(|request| request.host.clone())
                .unwrap_or_default();
            if dest.is_empty() {
                if let Some(conn_link) = &self.conn_link {
                    dest = conn_link.r_addr.clone();
                }
            }
            if !dest.contains(':') {
                dest = join_host_port(&dest, &self.dest_port());
            }
            *self
                .dest_addr
                .lock()
                .unwrap_or_else(|error| error.into_inner()) = dest.clone();
        }

        if let Some(packet) = &self.packet {
            return packet.dst_addr.clone();
        }

        self.dest_addr
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone()
    }

    /// `Metadata.Host`: the host part of the Host header.
    pub fn host(&self) -> String {
        let Some(request) = &self.request else {
            return String::new();
        };
        match request.host.find(':') {
            Some(index) => request.host[..index].to_string(),
            None => request.host.clone(),
        }
    }

    /// `Metadata.URL`.
    pub fn url(&self) -> String {
        let Some(request) = &self.request else {
            return String::new();
        };
        let https = request.tls
            || self
                .conn_link
                .as_ref()
                .map(|conn_link| conn_link.protocol() == Protocol::Https)
                .unwrap_or(false);
        let scheme = if https { "https" } else { "http" };
        format!("{}://{}{}", scheme, request.host, request.request_uri())
    }

    /// `Metadata.UserAgent`: returns the header value, inserting an empty
    /// `User-Agent` header when it is absent (matching the Go behavior).
    pub fn user_agent(&mut self) -> String {
        let Some(request) = &mut self.request else {
            return String::new();
        };
        match request.headers.get(http::header::USER_AGENT) {
            Some(value) => header_value_to_string(value),
            None => {
                request
                    .headers
                    .insert(http::header::USER_AGENT, HeaderValue::from_static(""));
                String::new()
            }
        }
    }

    /// Reads the request body (`Metadata.RequestBody`).
    pub fn request_body(&mut self, decode: bool) -> Option<Vec<u8>> {
        let request = self.request.as_mut()?;
        let body = request.body.clone()?;
        if !decode {
            return Some(body);
        }
        let encoding = content_encoding(&request.headers);
        match decode_body(&body, &encoding) {
            Ok(decoded) => Some(decoded),
            Err(error) => {
                log::warn!("RequestBody decodeBody error={}", error);
                Some(body)
            }
        }
    }

    /// Replaces the request body (`Metadata.UpdateRequestBody`).
    pub fn update_request_body(&mut self, new_body: Vec<u8>, encode: bool) {
        let Some(request) = self.request.as_mut() else {
            return;
        };
        let new_body = if encode {
            let encoding = content_encoding(&request.headers);
            match encode_body(&new_body, &encoding) {
                Ok(encoded) => encoded,
                Err(error) => {
                    log::warn!("UpdateRequestBody encodeBody error={}", error);
                    new_body
                }
            }
        } else {
            new_body
        };

        request.body = Some(new_body.clone());
        request.headers.remove(http::header::TRANSFER_ENCODING);
        request.headers.insert(
            http::header::CONTENT_LENGTH,
            HeaderValue::from_str(&new_body.len().to_string())
                .unwrap_or(HeaderValue::from_static("0")),
        );
    }

    /// Reads the response body (`Metadata.ResponseBody`).
    pub fn response_body(&mut self, decode: bool) -> Option<Vec<u8>> {
        let response = self.response.as_mut()?;
        let body = response.body.clone()?;
        if !decode {
            return Some(body);
        }
        let encoding = content_encoding(&response.headers);
        match decode_body(&body, &encoding) {
            Ok(decoded) => Some(decoded),
            Err(error) => {
                log::warn!("ResponseBody decodeBody error={}", error);
                Some(body)
            }
        }
    }

    /// Replaces the response body (`Metadata.UpdateResponseBody`).
    pub fn update_response_body(&mut self, new_body: Vec<u8>, encode: bool) {
        let Some(response) = self.response.as_mut() else {
            return;
        };
        let new_body = if encode {
            let encoding = content_encoding(&response.headers);
            match encode_body(&new_body, &encoding) {
                Ok(encoded) => encoded,
                Err(error) => {
                    log::warn!("UpdateResponseBody encodeBody error={}", error);
                    new_body
                }
            }
        } else {
            new_body
        };

        response.body = Some(new_body.clone());
        response.headers.remove(http::header::TRANSFER_ENCODING);
        response.headers.insert(
            http::header::CONTENT_LENGTH,
            HeaderValue::from_str(&new_body.len().to_string())
                .unwrap_or(HeaderValue::from_static("0")),
        );
    }

    /// Structured log fields (`Metadata.LogValue`).
    pub fn log_fields(&mut self) -> Vec<(&'static str, String)> {
        let user_agent = self.user_agent();
        vec![
            ("src_addr", self.src_addr()),
            ("dest_addr", self.dest_addr()),
            ("host", self.host()),
            ("user_agent", user_agent),
        ]
    }
}

/// Converts raw header bytes to the string Go observes (`string(bytes)`).
///
/// Go strings are byte strings; code that ranges over them (regexp2, `strings.Map`
/// via `strings.ToLower`) decodes UTF-8 and maps **each invalid byte** to
/// `U+FFFD` (Go's `[]rune(string(bytes))`). `String::from_utf8_lossy` instead
/// emits one replacement character per maximal invalid subsequence, so this
/// helper walks the `Utf8Error` boundaries and emits one `U+FFFD` per byte.
pub fn go_string_from_bytes(bytes: &[u8]) -> String {
    match std::str::from_utf8(bytes) {
        Ok(text) => text.to_string(),
        Err(_) => {
            let mut out = String::with_capacity(bytes.len());
            let mut rest = bytes;
            loop {
                match std::str::from_utf8(rest) {
                    Ok(text) => {
                        out.push_str(text);
                        break;
                    }
                    Err(error) => {
                        let valid = error.valid_up_to();
                        // The valid prefix is known-good UTF-8.
                        out.push_str(std::str::from_utf8(&rest[..valid]).unwrap_or_default());
                        let invalid = error.error_len().unwrap_or(rest.len() - valid);
                        for _ in 0..invalid {
                            out.push('\u{FFFD}');
                        }
                        rest = &rest[valid + invalid..];
                        if rest.is_empty() {
                            break;
                        }
                    }
                }
            }
            out
        }
    }
}

/// The Go string for an incoming header value (`Header.Get`).
///
/// `HeaderValue::to_str` only accepts visible ASCII, but bytes `0x80-0xFF`
/// (obs-text, including UTF-8) are legal header bytes and Go returns them
/// verbatim. This keeps those bytes instead of collapsing to `""`.
pub fn header_value_to_string(value: &HeaderValue) -> String {
    go_string_from_bytes(value.as_bytes())
}

fn content_encoding(headers: &HeaderMap) -> String {
    headers
        .get(http::header::CONTENT_ENCODING)
        .map(header_value_to_string)
        .unwrap_or_default()
}

fn join_host_port(host: &str, port: &str) -> String {
    if host.contains(':') {
        format!("[{}]:{}", host, port)
    } else {
        format!("{}:{}", host, port)
    }
}

/// Decodes a body according to its `Content-Encoding` (`decodeBody`).
pub fn decode_body(body: &[u8], encoding: &str) -> io::Result<Vec<u8>> {
    match encoding.to_ascii_lowercase().as_str() {
        "gzip" => {
            let mut decoder = MultiGzDecoder::new(body);
            let mut decoded = Vec::new();
            decoder.read_to_end(&mut decoded)?;
            Ok(decoded)
        }
        "" | "identity" => Ok(body.to_vec()),
        other => {
            log::warn!("unknown encoding encoding={}", other);
            Ok(body.to_vec())
        }
    }
}

/// Encodes a body according to its `Content-Encoding` (`encodeBody`).
pub fn encode_body(body: &[u8], encoding: &str) -> io::Result<Vec<u8>> {
    match encoding.to_ascii_lowercase().as_str() {
        "gzip" => {
            let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
            encoder.write_all(body)?;
            encoder.finish()
        }
        "" | "identity" => Ok(body.to_vec()),
        other => {
            log::warn!("unknown encoding encoding={}", other);
            Ok(body.to_vec())
        }
    }
}
