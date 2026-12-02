//! `redirect.RedirectHeader`: rewrites the request URL in place when the
//! redirect stays on the same host, or fetches the new URL and relays the
//! response when it points at another host.

use ua3f_core::common::{Action, ActionType, BoxError, Direction, Metadata};
use url::{Host, Url};

use crate::regex::{compile, replace_all};

use super::{client, RedirectError};

pub struct RedirectHeader {
    regex: fancy_regex::Regex,
    replace_value: String,
}

impl RedirectHeader {
    pub fn new(regex: &str, replace_value: impl Into<String>) -> Option<Self> {
        let regex = match compile(regex) {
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

        // `url::Url` normalizes away an explicit default port (`:80`); the
        // raw ASCII authority keeps Go's `u.Host` spelling for the comparison.
        let raw_authority = if request_url.is_ascii() {
            request_url
                .parse::<http::Uri>()
                .ok()
                .and_then(|uri| uri.authority().map(|authority| authority.as_str().to_string()))
        } else {
            None
        };
        let same_host = match raw_authority {
            Some(authority) => request.host == authority,
            None => same_authority(&request.host, &url),
        };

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
        client::send_request(conn_link, request, no_fragment.as_str())?;
        Ok(false)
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

/// Whether the redirect target names the same authority as the intercepted
/// request (`metadata.Request.Host == u.Host` in Go). Hosts are compared after
/// IDNA normalization so a Unicode host matches its punycode spelling.
fn same_authority(request_host: &str, url: &Url) -> bool {
    let Some(url_host) = url.host() else {
        return false;
    };
    let (host, port) = split_host_port(request_host);
    let Ok(request_host) = Host::parse(host.trim_matches(['[', ']'])) else {
        return false;
    };
    let request_host = match request_host {
        Host::Domain(domain) => domain,
        Host::Ipv4(address) => address.to_string(),
        Host::Ipv6(address) => address.to_string(),
    };
    let url_host = match url_host {
        Host::Domain(domain) => domain.to_string(),
        Host::Ipv4(address) => address.to_string(),
        Host::Ipv6(address) => address.to_string(),
    };
    request_host.eq_ignore_ascii_case(&url_host) && port == url.port()
}

/// Splits a `Host` header authority without requiring ASCII (`http::Authority`
/// rejects the Unicode hosts `net/url` accepts).
fn split_host_port(authority: &str) -> (&str, Option<u16>) {
    if let Some(rest) = authority.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            let host = &rest[..end];
            let port = rest[end + 1..]
                .strip_prefix(':')
                .and_then(|port| port.parse().ok());
            return (host, port);
        }
    }
    if authority.matches(':').count() == 1 {
        if let Some((host, port)) = authority.rsplit_once(':') {
            if let Ok(port) = port.parse::<u16>() {
                return (host, Some(port));
            }
        }
    }
    (authority, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn idn_hosts_match_after_normalization() {
        let url = Url::parse("http://bücher.example/new").expect("url");
        assert_eq!(url.host_str(), Some("xn--bcher-kva.example"));
        assert_eq!(
            Host::parse("bücher.example"),
            Ok(Host::Domain("xn--bcher-kva.example".to_string()))
        );
        assert!(same_authority("bücher.example", &url));
        // An explicit default port changes Go's `u.Host`, so it is not equal.
        assert!(!same_authority("bücher.example:80", &url));
        assert!(!same_authority("example.com", &url));
    }
}
