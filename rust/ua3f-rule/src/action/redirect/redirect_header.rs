//! `redirect.RedirectHeader`: rewrites the request URL in place when the
//! redirect stays on the same host, or fetches the new URL and relays the
//! response when it points at another host.

use ua3f_core::common::{Action, ActionType, BoxError, Direction, Metadata};
use url::Url;

use crate::regex::{compile_source, replace_all, CompiledRegex};

use super::{client, RedirectError};

pub struct RedirectHeader {
    regex: CompiledRegex,
    replace_value: String,
}

impl RedirectHeader {
    pub fn new(regex: &str, replace_value: impl Into<String>) -> Option<Self> {
        let regex = match compile_source(regex) {
            Ok(regex) => regex,
            Err(error) => {
                log::error!("Failed to compile regex for RedirectHeader error={error}");
                return None;
            }
        };
        Some(Self {
            regex,
            replace_value: replace_value.into(),
        })
    }
}

impl Action for RedirectHeader {
    fn action_type(&self) -> ActionType {
        ActionType::RedirectHeader
    }

    fn execute(&self, metadata: &mut Metadata) -> Result<bool, BoxError> {
        let request_url = metadata.url();

        if !self.regex.is_match(&request_url).unwrap_or(false) {
            return Ok(true);
        }

        let request_url = match replace_all(&self.regex, &request_url, &self.replace_value) {
            Ok(url) => url,
            Err(error) => {
                log::error!("r.regex.Replace error={error}");
                return Err(Box::new(error));
            }
        };
        // Go uses `net/url.Parse`, which accepts Unicode hosts/paths and
        // percent-encoding that `http::Uri` rejects. `url::Url` normalizes the
        // host to IDNA/punycode, so the request sent upstream stays ASCII.
        let url =
            Url::parse(&request_url).map_err(|error| RedirectError::Url(error.to_string()))?;
        let no_fragment = {
            let mut url = url.clone();
            url.set_fragment(None);
            url
        };
        let uri: http::Uri = no_fragment
            .as_str()
            .parse()
            .map_err(|error: http::uri::InvalidUri| RedirectError::Url(error.to_string()))?;

        let request = metadata.request.as_ref().ok_or(RedirectError::RequestNil)?;

        // Go compares `metadata.Request.Host == u.Host`, where `URL.Host`
        // excludes userinfo but preserves the explicit default port and the
        // raw spelling (no IDNA normalization). `url::Url` normalizes both
        // away, so derive the comparison authority from the replacement text.
        let authority = go_authority(&request_url);
        let same_host = authority == Some(request.host.as_str());

        if same_host {
            metadata
                .request
                .as_mut()
                .ok_or(RedirectError::RequestNil)?
                .uri = uri;
            return Ok(true);
        }

        if url.host().is_none() {
            return Err(
                RedirectError::Url(format!("redirect URL has no host: {request_url}")).into(),
            );
        }

        let conn_link = metadata
            .conn_link
            .as_ref()
            .ok_or(RedirectError::ClientConnNil)?;
        // The outgoing request must not carry the replacement URL's userinfo;
        // `dial_url` still uses the normalized host for DNS/TLS, while
        // `host_header` follows Go's `PunycodeHostPort` spelling.
        let mut dial_url = url.clone();
        dial_url.set_fragment(None);
        let _ = dial_url.set_username("");
        let _ = dial_url.set_password(None);
        let host_header = authority
            .map(|authority| outgoing_host(authority, &url))
            .unwrap_or_else(|| client::authority_string(&url));
        // Go's client turns `URL.User` into Basic auth unless the intercepted
        // request already carries an Authorization value. The raw replacement
        // text is needed because `url::Url` drops an empty `@` userinfo.
        let authorization = client::basic_authorization(&url, raw_has_userinfo(&request_url));

        let result = run_blocking(|| {
            client::send_request(
                conn_link,
                request,
                dial_url.as_str(),
                &host_header,
                authorization.as_deref(),
            )
        });
        match result {
            Ok(()) => Ok(false),
            // A response-write failure (closed client or a full writer queue
            // that stayed full past the timeout) leaves a partial redirect
            // response on the client connection. Return the terminal redirect
            // decision anyway so the server does not append the origin's
            // response to it.
            Err(error @ RedirectError::Io(_)) | Err(error @ RedirectError::ResponseBody(_)) => {
                log::error!("redirect response write error={error}");
                Ok(false)
            }
            Err(error) => Err(Box::new(error)),
        }
    }

    fn direction(&self) -> Direction {
        Direction::Request
    }

    fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "type": self.action_type().as_str(),
            "regex": self.regex.as_str(),
            "replace_value": self.replace_value,
        })
    }
}

/// Go's `URL.Host` for a raw replacement URL: the authority between `//` and
/// the path/query/fragment, with any userinfo removed. The host spelling and
/// an explicit default port are preserved; no IDNA normalization is applied,
/// matching Go's raw string comparison.
fn go_authority(raw_url: &str) -> Option<&str> {
    let (_, rest) = raw_url.split_once("://")?;
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..end];
    Some(match authority.rsplit_once('@') {
        Some((_, host)) => host,
        None => authority,
    })
}

/// Whether the raw replacement URL has a userinfo component. `url::Url`
/// normalizes an empty `http://@host/` userinfo away, but Go's `URL.User` stays
/// non-nil and its client still sends the empty Basic credentials.
fn raw_has_userinfo(raw_url: &str) -> bool {
    let Some((_, rest)) = raw_url.split_once("://") else {
        return false;
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    rest[..end].contains('@')
}

/// Go's `httpguts.PunycodeHostPort` for the outgoing `Host` header. An ASCII
/// authority is used verbatim, preserving an explicit default port; a Unicode
/// host is punycoded (as `url::Url` already normalised it) and any explicit
/// port from the raw authority is reattached.
fn outgoing_host(authority: &str, url: &Url) -> String {
    if authority.is_ascii() {
        return authority.to_string();
    }
    let host = url.host_str().unwrap_or(authority);
    match authority.rsplit_once(':') {
        Some((_, port)) if !port.is_empty() && port.bytes().all(|byte| byte.is_ascii_digit()) => {
            format!("{host}:{port}")
        }
        _ => host.to_string(),
    }
}

/// Runs the blocking redirect client without parking a Tokio worker when the
/// current runtime can move its other tasks to another thread.
fn run_blocking<T>(f: impl FnOnce() -> T) -> T {
    match tokio::runtime::Handle::try_current() {
        Ok(handle) if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(f)
        }
        _ => f(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn go_authority_matches_url_host_semantics() {
        assert_eq!(go_authority("http://example.com/x"), Some("example.com"));
        assert_eq!(
            go_authority("http://user:pass@example.com/x"),
            Some("example.com")
        );
        assert_eq!(
            go_authority("http://example.com:80/x?q=1"),
            Some("example.com:80")
        );
        assert_eq!(
            go_authority("https://example.com:443/x#frag"),
            Some("example.com:443")
        );
        assert_eq!(
            go_authority("http://[2001:db8::1]:8080/x"),
            Some("[2001:db8::1]:8080")
        );
        assert_eq!(go_authority("/relative"), None);
    }

    #[test]
    fn raw_userinfo_detection_keeps_empty_userinfo() {
        assert!(!raw_has_userinfo("http://example.com/x"));
        assert!(raw_has_userinfo("http://user:pass@example.com/x"));
        assert!(raw_has_userinfo("http://@example.com/x"));
        // An `@` in the path is not userinfo.
        assert!(!raw_has_userinfo("http://example.com/user@example"));
    }

    #[test]
    fn idn_comparison_is_raw_not_normalized() {
        // Go: `Request.Host == u.Host` compares the raw spellings, so a
        // punycode Host header does not match a Unicode replacement host.
        assert_eq!(
            go_authority("http://bücher.example/new"),
            Some("bücher.example")
        );
        assert_ne!(
            go_authority("http://bücher.example/new"),
            Some("xn--bcher-kva.example")
        );
    }

    #[test]
    fn outgoing_host_matches_punycode_host_port_semantics() {
        let url = Url::parse("http://bücher.example/new").expect("url");
        assert_eq!(
            outgoing_host(go_authority("http://bücher.example/new").unwrap(), &url),
            "xn--bcher-kva.example"
        );
        let url = Url::parse("http://bücher.example:8080/new").expect("url");
        assert_eq!(
            outgoing_host(
                go_authority("http://bücher.example:8080/new").unwrap(),
                &url
            ),
            "xn--bcher-kva.example:8080"
        );
        // ASCII authorities stay byte-for-byte, including default ports.
        let url = Url::parse("http://example.com:80/new").expect("url");
        assert_eq!(
            outgoing_host(go_authority("http://example.com:80/new").unwrap(), &url),
            "example.com:80"
        );
    }

    #[test]
    fn cross_host_idn_uses_punycode_host_header() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::{Arc, Mutex};
        use ua3f_core::common::{ConnLink, ConnWriter, HttpRequest, Metadata};

        struct Capture(Arc<Mutex<Vec<u8>>>);
        impl ConnWriter for Capture {
            fn write(&self, bytes: &[u8]) -> std::io::Result<()> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(())
            }
        }

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut request = Vec::new();
            let mut buffer = [0u8; 1024];
            while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                let read = stream.read(&mut buffer).expect("read request");
                if read == 0 {
                    break;
                }
                request.extend_from_slice(&buffer[..read]);
            }
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .expect("response");
            String::from_utf8_lossy(&request).to_string()
        });

        let raw = "http://bücher.example/new";
        let url = Url::parse(raw).expect("url");
        let host = outgoing_host(go_authority(raw).expect("authority"), &url);
        assert_eq!(host, "xn--bcher-kva.example");

        let mut metadata = Metadata::new();
        metadata.update_request(HttpRequest::new(
            http::Method::GET,
            http::Uri::from_static("http://example.com/path"),
        ));
        let output = Arc::new(Mutex::new(Vec::new()));
        let mut link = ConnLink::new();
        link.l_writer = Some(Arc::new(Capture(output.clone())));
        metadata.conn_link = Some(Arc::new(link));

        // Dial the local listener while keeping the IDN authority as the
        // outgoing Host, mirroring Go's URL/Host split.
        let dial = format!("http://127.0.0.1:{port}/new");
        client::send_request(
            metadata.conn_link.as_ref().expect("link"),
            metadata.request.as_ref().expect("request"),
            &dial,
            &host,
            None,
        )
        .expect("send request");

        let request = server.join().expect("server");
        let lower = request.to_ascii_lowercase();
        assert!(
            lower.contains("\r\nhost: xn--bcher-kva.example\r\n"),
            "outgoing Host must be punycoded: {request}"
        );
        let relayed = output.lock().unwrap().clone();
        assert!(
            String::from_utf8_lossy(&relayed).starts_with("HTTP/1.1 200 OK\r\n"),
            "redirect response was not relayed"
        );
    }
}
