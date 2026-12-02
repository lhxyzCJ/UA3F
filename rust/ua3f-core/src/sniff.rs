//! Protocol sniffing, ported from `internal/sniff/`.
//!
//! The Go implementation works on a `*bufio.Reader` and peeks without
//! consuming. The Rust port works on the already-buffered bytes (`&[u8]`) and
//! returns [`PeekEof`] wherever `bufio.Reader.Peek` would return `io.EOF`.

use std::fmt;

/// Sniffed protocol types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Protocol {
    Tcp,
    Http,
    Https,
    Tls,
    WebSocket,
    Ssh,
}

impl Protocol {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "TCP",
            Self::Http => "HTTP",
            Self::Https => "HTTPS",
            Self::Tls => "TLS",
            Self::WebSocket => "WebSocket",
            Self::Ssh => "SSH",
        }
    }
}

impl fmt::Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The `io.EOF` that `bufio.Reader.Peek` reports when fewer bytes are buffered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeekEof;

impl fmt::Display for PeekEof {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("peek: EOF")
    }
}

impl std::error::Error for PeekEof {}

/// Result of a sniffing call.
pub type SniffResult<T> = Result<T, PeekEof>;

const HTTP_METHODS: [&[u8]; 9] = [
    b"GET", b"POST", b"HEAD", b"CONNECT", b"PUT", b"DELETE", b"OPTIONS", b"PATCH", b"TRACE",
];

const MAX_METHOD_LEN: usize = 7;

/// Peeks the first few bytes and checks for a known HTTP method prefix.
///
/// Port of `beginWithHTTPMethod`: the trie walk is equivalent to checking, for
/// every byte prefix, whether it completes a method or still prefixes one.
pub fn begin_with_http_method(buf: &[u8]) -> SniffResult<bool> {
    let mut previous_len = 0usize;
    for length in 3..=MAX_METHOD_LEN {
        if buf.len() < length {
            return Err(PeekEof);
        }
        for index in previous_len..length {
            let prefix = &buf[..=index];
            if HTTP_METHODS.contains(&prefix) {
                return Ok(true);
            }
            let still_prefix = HTTP_METHODS
                .iter()
                .any(|method| method.len() > prefix.len() && &method[..prefix.len()] == prefix);
            if !still_prefix {
                return Ok(false);
            }
        }
        previous_len = length;
    }
    Ok(false)
}

/// Reads a line without consuming it; mirrors `peekLineSlice`.
fn peek_line(buf: &[u8], max_size: usize) -> SniffResult<&[u8]> {
    if max_size == 0 {
        return Err(PeekEof);
    }
    let peek_size = max_size.min(buf.len());
    let slice = &buf[..peek_size];
    match slice.iter().position(|byte| *byte == b'\n') {
        Some(index) => {
            let mut line = &slice[..index];
            if line.last() == Some(&b'\r') {
                line = &line[..line.len() - 1];
            }
            Ok(line)
        }
        None => Err(PeekEof),
    }
}

/// Parses `"GET /foo HTTP/1.1"` into its three parts; mirrors `parseRequestLine`.
fn parse_request_line(line: &str) -> Option<(&str, &str, &str)> {
    let (method, rest) = line.split_once(' ')?;
    let (request_uri, proto) = rest.split_once(' ')?;
    Some((method, request_uri, proto))
}

/// Peeks the first few bytes and checks for a known HTTP method prefix.
pub fn sniff_http_request(buf: &[u8]) -> SniffResult<bool> {
    let begin_http = begin_with_http_method(buf)?;

    let line = match peek_line(buf, 128) {
        Ok(line) => line,
        Err(_) => return Ok(begin_http),
    };
    let line = match std::str::from_utf8(line) {
        Ok(line) => line,
        Err(_) => return Ok(begin_http),
    };
    let (_, _, proto) = match parse_request_line(line) {
        Some(parts) => parts,
        None => return Ok(begin_http),
    };
    if proto != "HTTP/1.1" && proto != "HTTP/1.0" {
        return Ok(false);
    }
    Ok(begin_http)
}

/// Peeks the response line and checks for an `HTTP/1.x` status line.
pub fn sniff_http_response(buf: &[u8]) -> SniffResult<bool> {
    if buf.len() < 6 {
        return Err(PeekEof);
    }
    Ok(&buf[..6] == b"HTTP/1")
}

/// Fast HTTP check: only the method prefix.
pub fn sniff_http_fast(buf: &[u8]) -> SniffResult<bool> {
    begin_with_http_method(buf)
}

/// TLS record check: handshake record with a TLS 1.0-1.3 record version.
pub fn sniff_tls(buf: &[u8]) -> SniffResult<bool> {
    if buf.len() < 3 {
        return Err(PeekEof);
    }
    let header = &buf[..3];
    if header[0] != 0x16 {
        return Ok(false);
    }
    if header[1] != 0x03 {
        return Ok(false);
    }
    if !(0x01..=0x04).contains(&header[2]) {
        return Ok(false);
    }
    Ok(true)
}

/// SSH banner check (`SSH-`).
pub fn sniff_ssh(buf: &[u8]) -> SniffResult<bool> {
    if buf.len() < 4 {
        return Err(PeekEof);
    }
    Ok(&buf[..4] == b"SSH-")
}

/// WebSocket frame check: a masked client frame with a valid opcode.
pub fn sniff_websocket(buf: &[u8]) -> SniffResult<bool> {
    if buf.len() < 2 {
        return Err(PeekEof);
    }

    let b0 = buf[0];
    let b1 = buf[1];

    let rsv = b0 & 0x70; // RSV1-3
    let opcode = b0 & 0x0F; // opcode
    let mask = b1 & 0x80; // MASK

    // Frames from a client to a server must be masked.
    if mask == 0 {
        return Ok(false);
    }
    // RSV bits must be clear.
    if rsv != 0 {
        return Ok(false);
    }
    // Opcode must be in the valid range.
    if opcode > 0x0A {
        return Ok(false);
    }

    Ok(true)
}

/// Information extracted from a TLS ClientHello.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TlsInfo {
    /// SNI from the ClientHello, empty when absent.
    pub server_name: String,
}

impl fmt::Display for TlsInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TLS(SNI={})", self.server_name)
    }
}

/// The Go servers read through a 16 KiB `bufio.Reader`; `Peek(5 + record_len)`
/// returns `ErrBufferFull` for totals above this, and `ProcessLR` forwards the
/// connection raw without attempting MitM.
pub const MAX_TLS_PRELUDE_LEN: usize = 16384;

/// Validates the 5-byte TLS record header and returns the total record length
/// (`5 + record_len`) when it can start a ClientHello.
///
/// `Ok(None)` is a definitive "not a TLS ClientHello"; `Err(PeekEof)` means the
/// header itself is not buffered yet.
fn tls_client_hello_record_len(buf: &[u8]) -> SniffResult<Option<usize>> {
    if buf.len() < 5 {
        return Err(PeekEof);
    }

    let header = &buf[..5];
    // TLS record type 0x16 = Handshake.
    if header[0] != 0x16 {
        return Ok(None);
    }
    // TLS version major.
    if header[1] != 0x03 {
        return Ok(None);
    }
    // TLS version minor 0x01-0x04.
    if !(0x01..=0x04).contains(&header[2]) {
        return Ok(None);
    }

    // Record length (bytes 3-4).
    let record_len = u16::from_be_bytes([header[3], header[4]]) as usize;
    if record_len == 0 || record_len > 16384 {
        return Ok(None);
    }

    Ok(Some(5 + record_len))
}

/// Detects a TLS ClientHello and extracts the SNI without consuming the data.
///
/// Port of `SniffTLSClientHello`. Returns `Ok(None)` only when the data is
/// definitively not a TLS ClientHello (or the declared record exceeds Go's
/// 16 KiB bufio buffer). A valid record header whose declared record is within
/// that cap but not fully buffered returns `Err(PeekEof)` so callers keep
/// reading (Go's `bufio.Reader.Peek(totalLen)` blocks until the whole record
/// arrives). A complete ClientHello without SNI returns
/// `Ok(Some(TlsInfo { server_name: "" }))`.
pub fn sniff_tls_client_hello(buf: &[u8]) -> SniffResult<Option<TlsInfo>> {
    let Some(total_len) = tls_client_hello_record_len(buf)? else {
        return Ok(None);
    };
    // Go's 16 KiB reader makes `Peek(5 + record_len)` fail with ErrBufferFull
    // for totals 16385..=16389; those connections are forwarded raw.
    if total_len > MAX_TLS_PRELUDE_LEN {
        return Ok(None);
    }
    if buf.len() < total_len {
        return Err(PeekEof);
    }

    let sni = extract_sni(&buf[5..total_len]);
    Ok(Some(TlsInfo { server_name: sni }))
}

/// EOF fallback matching Go's `SniffTLSClientHello` partial path: after
/// `Peek(totalLen)` reports `io.EOF`, Go parses `Peek(reader.Buffered())` when
/// at least 44 bytes are available.
///
/// Returns `None` when the buffered prefix cannot start a ClientHello record,
/// exceeds Go's 16 KiB reader, or is shorter than 44 bytes. The returned
/// [`TlsInfo`] may have an empty `server_name` when the SNI extension was cut
/// off.
pub fn sniff_tls_client_hello_partial(buf: &[u8]) -> Option<TlsInfo> {
    match tls_client_hello_record_len(buf) {
        Ok(Some(total_len)) if total_len <= MAX_TLS_PRELUDE_LEN => {}
        _ => return None,
    }
    if buf.len() < 44 {
        return None;
    }
    Some(TlsInfo {
        server_name: extract_sni(&buf[5..]),
    })
}

/// Parses the handshake message to find the SNI extension.
fn extract_sni(data: &[u8]) -> String {
    if data.len() < 39 {
        return String::new();
    }

    // Handshake type: ClientHello = 0x01.
    if data[0] != 0x01 {
        return String::new();
    }

    // Handshake length (3 bytes).
    let handshake_len = ((data[1] as usize) << 16) | ((data[2] as usize) << 8) | data[3] as usize;
    let handshake_len = handshake_len.min(data.len() - 4);
    let data = &data[4..4 + handshake_len];

    // Client version (2 bytes) + Random (32 bytes) = 34 bytes.
    if data.len() < 34 {
        return String::new();
    }
    let mut pos = 34usize;

    // Session ID.
    if pos >= data.len() {
        return String::new();
    }
    let session_id_len = data[pos] as usize;
    pos += 1 + session_id_len;
    if pos >= data.len() {
        return String::new();
    }

    // Cipher suites.
    if pos + 2 > data.len() {
        return String::new();
    }
    let cipher_suites_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
    pos += 2 + cipher_suites_len;
    if pos >= data.len() {
        return String::new();
    }

    // Compression methods.
    if pos >= data.len() {
        return String::new();
    }
    let compression_len = data[pos] as usize;
    pos += 1 + compression_len;
    if pos >= data.len() {
        return String::new();
    }

    // Extensions.
    if pos + 2 > data.len() {
        return String::new();
    }
    let extensions_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
    pos += 2;
    let end = (pos + extensions_len).min(data.len());

    while pos + 4 <= end {
        let extension_type = u16::from_be_bytes([data[pos], data[pos + 1]]);
        let extension_len = u16::from_be_bytes([data[pos + 2], data[pos + 3]]) as usize;
        pos += 4;

        if pos + extension_len > end {
            break;
        }

        // SNI extension type = 0x0000.
        if extension_type == 0x0000 {
            return parse_sni_extension(&data[pos..pos + extension_len]);
        }

        pos += extension_len;
    }

    String::new()
}

/// Parses the SNI extension data to extract the hostname.
fn parse_sni_extension(data: &[u8]) -> String {
    if data.len() < 5 {
        return String::new();
    }

    // Server name list length (2 bytes).
    let mut list_len = u16::from_be_bytes([data[0], data[1]]) as usize;
    if list_len + 2 > data.len() {
        list_len = data.len() - 2;
    }

    let mut pos = 2usize;
    let end = 2 + list_len;

    while pos + 3 <= end {
        let name_type = data[pos];
        let name_len = u16::from_be_bytes([data[pos + 1], data[pos + 2]]) as usize;
        pos += 3;

        if pos + name_len > end {
            break;
        }

        // Host name type = 0.
        if name_type == 0 {
            if let Ok(name) = std::str::from_utf8(&data[pos..pos + name_len]) {
                if is_valid_hostname(name) {
                    return name.to_string();
                }
            }
        }

        pos += name_len;
    }

    String::new()
}

/// Basic hostname validation (mirrors `isValidHostname`).
fn is_valid_hostname(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    host.bytes().all(|byte| {
        byte.is_ascii_lowercase()
            || byte.is_ascii_uppercase()
            || byte.is_ascii_digit()
            || byte == b'.'
            || byte == b'-'
            || byte == b'_'
    })
}

/// Sniffs the protocol of the buffered stream.
///
/// Mirrors `SniffProtocol`: errors from the individual checks are ignored and
/// fall through to the next check, ending in `TCP`.
pub fn sniff_protocol(buf: &[u8]) -> Protocol {
    if matches!(sniff_tls(buf), Ok(true)) {
        return Protocol::Tls;
    }
    if matches!(sniff_http_request(buf), Ok(true)) {
        return Protocol::Http;
    }
    if matches!(sniff_ssh(buf), Ok(true)) {
        return Protocol::Ssh;
    }
    Protocol::Tcp
}
