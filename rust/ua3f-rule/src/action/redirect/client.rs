//! Blocking HTTP client for `REDIRECT-HEADER` requests to another host
//! (`redirect.sendRequest`).
//!
//! Go builds an `http.Client` whose dialer sets `SO_MARK` to `0xc9`, then
//! writes the response straight to the client connection. We use ureq's
//! pluggable transport to do the same: a custom connector creates the TCP
//! socket with the mark before ureq adds TLS, redirects and response framing.
//!
//! Gzip is handled here instead of by ureq, because Go only decompresses when
//! its transport added `Accept-Encoding: gzip` itself. When the intercepted
//! request already carried `Accept-Encoding`, the compressed bytes and
//! `Content-Encoding`/`Content-Length` headers are forwarded unchanged.

use std::io::{BufReader, Cursor, Read, Write};
use std::net::{SocketAddr, TcpStream};

use base64::Engine as _;
use flate2::read::MultiGzDecoder;
use http::{header, HeaderMap, HeaderValue};
use ua3f_core::common::http1::{response_body_allowed, serialize_response};
use ua3f_core::common::{ConnLink, HttpRequest, HttpResponse};
use ureq3::config::{Config, RedirectAuthHeaders};
use ureq3::tls::{Certificate, RootCerts, TlsConfig};
use ureq3::unversioned::resolver::DefaultResolver;
use ureq3::unversioned::transport::{
    Buffers, ConnectProxyConnector, ConnectionDetails, Connector, Either, LazyBuffers, NextTimeout,
    RustlsConnector, Transport,
};
use ureq3::{Agent, Error as UreqError, SendBody};
use url::Url;

use super::RedirectError;

/// `base.SO_MARK`: the socket mark the Go server uses for its own dials.
pub const SO_MARK: u32 = 0xc9;

/// Go's `http.Transport` default user agent.
const DEFAULT_USER_AGENT: &str = "Go-http-client/1.1";

/// `sendRequest`: performs the request and relays its response to the client
/// side of `link`.
///
/// `host` is Go's `URL.Host` spelling for the replacement URL (userinfo
/// stripped, explicit default port preserved); it is used verbatim for the
/// outgoing `Host` header.
pub fn send_request(
    link: &ConnLink,
    request: &HttpRequest,
    url: &str,
    host: &str,
    authorization: Option<&str>,
) -> Result<(), RedirectError> {
    let parsed = Url::parse(url).map_err(|error| RedirectError::Url(error.to_string()))?;
    let method = request.method.clone();
    let is_head = method == http::Method::HEAD;
    let host = if host.is_empty() {
        authority_string(&parsed)
    } else {
        host.to_string()
    };
    let chunked =
        request.chunked || header_token(&request.headers, header::TRANSFER_ENCODING, "chunked");
    let mut headers = request.headers.clone();
    for name in [
        header::HOST,
        header::CONTENT_LENGTH,
        header::TRANSFER_ENCODING,
        header::TRAILER,
    ] {
        headers.remove(name);
    }
    // The server already answered the client's `Expect: 100-continue`; the
    // buffered body is sent immediately, so forwarding the expectation would
    // only make the redirect target wait for an interim response this
    // synchronous client cannot service.
    headers.remove(header::EXPECT);
    // Go's cloned request keeps `Trailer` and writes the declared names in the
    // head plus their values after the body. ureq has no API to emit chunked
    // trailers, so the declarations are dropped here; this is an accepted
    // library-limited wire deviation for cross-host redirects.
    if !headers.contains_key(header::USER_AGENT) {
        headers.insert(
            header::USER_AGENT,
            HeaderValue::from_static(DEFAULT_USER_AGENT),
        );
    }
    // Go's `http.Client` adds Basic auth from `URL.User` when the cloned
    // request has no Authorization value (`Header.Get == ""`, so an empty
    // value counts as absent). Caller-supplied credentials win.
    if let Some(value) = authorization {
        if header_is_empty(&headers, header::AUTHORIZATION) {
            headers.insert(
                header::AUTHORIZATION,
                HeaderValue::from_str(value)
                    .map_err(|error| RedirectError::Request(error.to_string()))?,
            );
        }
    }
    // Go's transport adds `Accept-Encoding: gzip` only when the request did
    // not already have a (non-empty) `Accept-Encoding` or `Range`, and the
    // method is not HEAD; only then does it transparently decompress. When the
    // caller supplied the header we forward it and relay the compressed body
    // untouched.
    let added_gzip = method != http::Method::HEAD
        && header_is_empty(&headers, header::ACCEPT_ENCODING)
        && header_is_empty(&headers, header::RANGE);
    if added_gzip {
        headers.insert(header::ACCEPT_ENCODING, HeaderValue::from_static("gzip"));
    }
    if !host.is_empty() {
        headers.insert(
            header::HOST,
            HeaderValue::from_bytes(host.as_bytes())
                .map_err(|error| RedirectError::Request(error.to_string()))?,
        );
    }

    // `Request.Clone` keeps `ContentLength`/`TransferEncoding`: a chunked
    // request stays chunked and an explicit `Content-Length: 0` is preserved.
    let explicit_length = request.headers.contains_key(header::CONTENT_LENGTH);
    let method_wants_length = matches!(
        method,
        http::Method::POST | http::Method::PUT | http::Method::PATCH
    );
    let body = match &request.body {
        Some(body) if chunked => Some(OutgoingBody::Chunked(body.clone())),
        Some(body) if !body.is_empty() => Some(OutgoingBody::Sized(body.clone())),
        Some(body) if explicit_length => Some(OutgoingBody::Sized(body.clone())),
        Some(_) | None if chunked => Some(OutgoingBody::Chunked(Vec::new())),
        Some(_) | None if explicit_length || method_wants_length => {
            Some(OutgoingBody::Sized(Vec::new()))
        }
        _ => None,
    };

    let agent = build_agent();
    let builder = http::Request::builder()
        .method(method)
        .uri(parsed.as_str())
        .version(request.version);
    let builder = {
        let mut builder = builder;
        for (name, value) in headers.iter() {
            builder = builder.header(name.clone(), value.clone());
        }
        builder
    };

    let response = match body {
        Some(OutgoingBody::Chunked(bytes)) => {
            let request = builder
                .body(SendBody::from_owned_reader(Cursor::new(bytes)))
                .map_err(|error| RedirectError::Request(error.to_string()))?;
            agent
                .run(request)
                .map_err(|error| RedirectError::Request(error.to_string()))?
        }
        Some(OutgoingBody::Sized(bytes)) => {
            let body = ureq3::Body::builder().data(bytes);
            let request = builder
                .body(body)
                .map_err(|error| RedirectError::Request(error.to_string()))?;
            agent
                .run(request)
                .map_err(|error| RedirectError::Request(error.to_string()))?
        }
        None => {
            let request = builder
                .body(SendBody::none())
                .map_err(|error| RedirectError::Request(error.to_string()))?;
            agent
                .run(request)
                .map_err(|error| RedirectError::Request(error.to_string()))?
        }
    };

    relay_response(link, response, is_head, added_gzip)
}

enum OutgoingBody {
    Chunked(Vec<u8>),
    Sized(Vec<u8>),
}

pub(super) fn authority_string(url: &Url) -> String {
    let Some(host) = url.host() else {
        return String::new();
    };
    let host = match host {
        url::Host::Domain(domain) => domain.to_string(),
        url::Host::Ipv4(address) => address.to_string(),
        url::Host::Ipv6(address) => format!("[{address}]"),
    };
    match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host,
    }
}

/// Go's implicit `Authorization` header for a URL with userinfo:
/// `Basic base64(user:pass)` where both parts come from the percent-decoded
/// `URL.User`. `has_userinfo` comes from the raw replacement URL because
/// `url::Url` drops an empty userinfo such as `http://@host/`, while Go keeps
/// `URL.User` non-nil and still sends `Basic Og==`.
pub(super) fn basic_authorization(url: &Url, has_userinfo: bool) -> Option<String> {
    if !has_userinfo {
        return None;
    }
    let mut credentials = percent_encoding::percent_decode_str(url.username()).collect::<Vec<u8>>();
    credentials.push(b':');
    if let Some(password) = url.password() {
        credentials.extend(percent_encoding::percent_decode_str(password));
    }
    let encoded = base64::engine::general_purpose::STANDARD.encode(credentials);
    Some(format!("Basic {encoded}"))
}

fn relay_response(
    link: &ConnLink,
    response: http::Response<ureq3::Body>,
    is_head: bool,
    decode_gzip: bool,
) -> Result<(), RedirectError> {
    let status = response.status();
    let version = response.version();
    let (parts, body) = response.into_parts();
    let headers = parts.headers;

    let original_chunked = header_token(&headers, header::TRANSFER_ENCODING, "chunked");
    let has_content_length = headers.contains_key(header::CONTENT_LENGTH);
    let body_allowed = response_body_allowed(status)
        && !is_head
        && status != http::StatusCode::SWITCHING_PROTOCOLS;
    let gzip_body = decode_gzip
        && headers
            .get(header::CONTENT_ENCODING)
            .and_then(|value| value.to_str().ok())
            .map(|value| value.trim().eq_ignore_ascii_case("gzip"))
            .unwrap_or(false);
    // A body with neither Content-Length nor chunked framing (including one
    // ureq would strip for decompression) is close-delimited.
    let unframed = body_allowed && (gzip_body || (!original_chunked && !has_content_length));

    // `ureq` (via the `http` crate) discards the upstream reason phrase, so a
    // custom phrase cannot be preserved; `HttpResponse::new` falls back to the
    // canonical reason just like Go does for unknown status codes.
    let mut relayed = HttpResponse::new(status);
    relayed.version = version;
    relayed.headers = headers;
    relayed
        .headers
        .insert(header::CONNECTION, HeaderValue::from_static("close"));
    if gzip_body {
        relayed.headers.remove(header::CONTENT_ENCODING);
        relayed.headers.remove(header::CONTENT_LENGTH);
        relayed.headers.remove(header::TRANSFER_ENCODING);
    } else if unframed {
        relayed.headers.remove(header::CONTENT_LENGTH);
        relayed.headers.remove(header::TRANSFER_ENCODING);
    }
    let chunked_framing = body_allowed && original_chunked && !unframed;
    relayed.chunked = chunked_framing;
    relayed.close_delimited = unframed;
    // Header-only serialization: `is_head` suppresses the body while keeping
    // the framing headers (chunked/Content-Length) intact.
    relayed.is_head = is_head || body_allowed;
    relayed.body = None;

    let head = serialize_response(&relayed);
    link.write_l(&head)?;

    if !body_allowed {
        return Ok(());
    }

    let reader: Box<dyn Read> = if gzip_body {
        Box::new(MultiGzDecoder::new(body.into_reader()))
    } else {
        Box::new(body.into_reader())
    };
    let mut reader = BufReader::new(reader);
    let mut buffer = [0u8; 16 * 1024];
    if chunked_framing {
        loop {
            let read = reader
                .read(&mut buffer)
                .map_err(|error| RedirectError::ResponseBody(error.to_string()))?;
            if read == 0 {
                break;
            }
            link.write_l(format!("{read:x}\r\n").as_bytes())?;
            link.write_l(&buffer[..read])?;
            link.write_l(b"\r\n")?;
        }
        link.write_l(b"0\r\n\r\n")?;
    } else {
        loop {
            let read = reader
                .read(&mut buffer)
                .map_err(|error| RedirectError::ResponseBody(error.to_string()))?;
            if read == 0 {
                break;
            }
            link.write_l(&buffer[..read])?;
        }
    }
    Ok(())
}

fn header_token(headers: &HeaderMap, name: header::HeaderName, token: &str) -> bool {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(|value| {
            value
                .split(',')
                .any(|part| part.trim().eq_ignore_ascii_case(token))
        })
        .unwrap_or(false)
}

/// Go's `Header.Get(name) == ""`: absent or an empty value (first value).
fn header_is_empty(headers: &HeaderMap, name: header::HeaderName) -> bool {
    headers
        .get(name)
        .map(|value| value.as_bytes().is_empty())
        .unwrap_or(true)
}

/// Mirrors the Go `sendRequest` client: dial with `SO_MARK`, follow up to ten
/// redirects, and treat every HTTP status as a response. A fresh agent is
/// built per request so no connection is reused across transfers (`http.Client`
/// is constructed per `sendRequest` in Go).
fn build_agent() -> Agent {
    let tls = native_tls_config();
    let config = Config::builder()
        // The caller's headers are forwarded explicitly (including
        // `Accept-Encoding`/`User-Agent`), so disable ureq's defaults.
        .user_agent("")
        .accept("")
        .accept_encoding("")
        .proxy(None)
        .http_status_as_error(false)
        .max_redirects(10)
        .redirect_auth_headers(RedirectAuthHeaders::SameHost)
        .tls_config(tls)
        .build();

    let connector =
        ().chain(ConnectProxyConnector::default())
            .chain(MarkedTcpConnector)
            .chain(RustlsConnector::default());
    Agent::with_parts(config, connector, DefaultResolver::default())
}

fn native_tls_config() -> TlsConfig {
    let mut builder = TlsConfig::builder();
    let loaded = rustls_native_certs::load_native_certs();
    if !loaded.certs.is_empty() {
        let certs: Vec<Certificate<'static>> = loaded
            .certs
            .iter()
            .map(|cert| Certificate::from_der(cert.as_ref()).to_owned())
            .collect();
        builder = builder.root_certs(RootCerts::new_with_certs(&certs));
    }
    builder.build()
}

/// A TCP connector that sets `SO_MARK` before connecting, mirroring Go's
/// `net.Dialer.Control`.
#[derive(Debug, Default)]
struct MarkedTcpConnector;

impl<In: Transport> Connector<In> for MarkedTcpConnector {
    type Out = Either<In, MarkedTransport>;

    fn connect(
        &self,
        details: &ConnectionDetails,
        chained: Option<In>,
    ) -> Result<Option<Self::Out>, UreqError> {
        if let Some(transport) = chained {
            return Ok(Some(Either::A(transport)));
        }

        let mut last_error = None;
        for addr in details.addrs.iter() {
            match connect_one(*addr, details.timeout) {
                Ok(stream) => {
                    if details.config.no_delay() {
                        stream.set_nodelay(true)?;
                    }
                    let buffers = LazyBuffers::new(
                        details.config.input_buffer_size(),
                        details.config.output_buffer_size(),
                    );
                    return Ok(Some(Either::B(MarkedTransport {
                        stream,
                        buffers,
                        timeout_write: None,
                        timeout_read: None,
                    })));
                }
                // Go's `net.Dialer` tries every resolved address and reports
                // the last failure; only the successful dial is returned.
                Err(error) => last_error = Some(error),
            }
        }

        Err(UreqError::Io(last_error.unwrap_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::ConnectionRefused, "Connection refused")
        })))
    }
}

fn connect_one(addr: SocketAddr, timeout: NextTimeout) -> std::io::Result<TcpStream> {
    let domain = if addr.is_ipv4() {
        socket2::Domain::IPV4
    } else {
        socket2::Domain::IPV6
    };
    let socket = socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))?;

    #[cfg(any(target_os = "linux", target_os = "android"))]
    if let Err(error) = socket.set_mark(SO_MARK) {
        // Go's `sendRequest` ignores the `SetsockoptInt` result inside the
        // RawConn Control callback and still dials; unprivileged CI runners
        // get EPERM here.
        log::warn!("redirect client: failed to set SO_MARK={SO_MARK}: {error}");
    }

    match (timeout.not_zero(), socket2::SockAddr::from(addr)) {
        (Some(timeout), addr) => socket.connect_timeout(&addr, *timeout)?,
        (None, addr) => socket.connect(&addr)?,
    }
    Ok(socket.into())
}

/// Minimal blocking transport over the marked socket. It mirrors ureq's
/// private `TcpTransport` so the `SO_MARK` socket option is applied before
/// the connection is established.
#[derive(Debug)]
struct MarkedTransport {
    stream: TcpStream,
    buffers: LazyBuffers,
    timeout_write: Option<std::time::Duration>,
    timeout_read: Option<std::time::Duration>,
}

impl MarkedTransport {
    fn apply_timeout(
        current: &mut Option<std::time::Duration>,
        timeout: NextTimeout,
        stream: &TcpStream,
        set: impl Fn(&TcpStream, Option<std::time::Duration>) -> std::io::Result<()>,
    ) -> std::io::Result<()> {
        let desired = timeout.not_zero().map(|duration| *duration);
        if *current == desired {
            return Ok(());
        }
        set(stream, desired)?;
        *current = desired;
        Ok(())
    }
}

impl Transport for MarkedTransport {
    fn buffers(&mut self) -> &mut dyn Buffers {
        &mut self.buffers
    }

    fn transmit_output(&mut self, amount: usize, timeout: NextTimeout) -> Result<(), UreqError> {
        let timeout = timeout.for_write();
        let stream = &self.stream;
        Self::apply_timeout(
            &mut self.timeout_write,
            timeout,
            stream,
            |stream, timeout| stream.set_write_timeout(timeout),
        )?;
        let output = &self.buffers.output()[..amount];
        match self.stream.write_all(output) {
            Ok(()) => Ok(()),
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) =>
            {
                Err(UreqError::Timeout(timeout.reason))
            }
            Err(error) => Err(UreqError::Io(error)),
        }
    }

    fn await_input(&mut self, timeout: NextTimeout) -> Result<bool, UreqError> {
        let timeout = timeout.for_read();
        let stream = &self.stream;
        Self::apply_timeout(
            &mut self.timeout_read,
            timeout,
            stream,
            |stream, timeout| stream.set_read_timeout(timeout),
        )?;

        let input = self.buffers.input_append_buf();
        let amount = match self.stream.read(input) {
            Ok(amount) => amount,
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) =>
            {
                return Err(UreqError::Timeout(timeout.reason));
            }
            Err(error) => return Err(UreqError::Io(error)),
        };
        self.buffers.input_appended(amount);
        Ok(amount > 0)
    }

    fn is_open(&mut self) -> bool {
        if self.stream.set_nonblocking(true).is_err() {
            return false;
        }
        let open = matches!(
            self.stream.read(&mut [0]),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock
        );
        let _ = self.stream.set_nonblocking(false);
        open
    }
}
