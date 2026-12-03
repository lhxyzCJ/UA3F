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
        let url = Url::parse(&request_url).map_err(|error| RedirectError::Url(error.to_string()))?;
        let no_fragment = {
            let mut url = url.clone();
            url.set_fragment(None);
            url
        };
        let uri: http::Uri = no_fragment
            .as_str()
            .parse()
            .map_err(|error: http::uri::InvalidUri| RedirectError::Url(error.to_string()))?;

        let request = metadata
            .request
            .as_ref()
            .ok_or(RedirectError::RequestNil)?;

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
            return Err(RedirectError::Url(format!(
                "redirect URL has no host: {request_url}"
            ))
            .into());
        }

        let conn_link = metadata
            .conn_link
            .as_ref()
            .ok_or(RedirectError::ClientConnNil)?;
        // The outgoing request must not carry the replacement URL's userinfo;
        // `dial_url` still uses the normalized host for DNS/TLS, while
        // `host_header` is Go's raw `u.Host` spelling.
        let mut dial_url = url.clone();
        dial_url.set_fragment(None);
        let _ = dial_url.set_username("");
        let _ = dial_url.set_password(None);
        let host_header = authority
            .map(str::to_string)
            .unwrap_or_else(|| client::authority_string(&url));

        let result = run_blocking(|| {
            client::send_request(conn_link, request, dial_url.as_str(), &host_header)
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

/// Runs the blocking redirect client without parking a Tokio worker when the
/// current runtime can move its other tasks to another thread.
fn run_blocking<T>(f: impl FnOnce() -> T) -> T {
    match tokio::runtime::Handle::try_current() {
        Ok(handle)
            if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread =>
        {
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
        assert_eq!(
            go_authority("http://example.com/x"),
            Some("example.com")
        );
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
}
