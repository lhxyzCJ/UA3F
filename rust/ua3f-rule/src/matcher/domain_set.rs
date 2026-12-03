//! `match.DomainSet`: the request host has a domain from a local file or a
//! remote URL as suffix. The list loads asynchronously, like the Go code.
//!
//! The remote loader mirrors Go's `http.Get` defaults: `HTTP_PROXY` /
//! `HTTPS_PROXY` with `NO_PROXY`, up to ten redirects, and the
//! `Go-http-client/1.1` user agent. The list parser works on bytes with Go's
//! 64 KiB scanner token limit and keeps invalid UTF-8 intact.

use std::fs;
use std::io::Read;
use std::net::IpAddr;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};

use ua3f_core::common::{Action, ActionTarget, Metadata, Rule, RuleType};
use ua3f_core::config;
use ua3f_core::statistics::Recorder;
use url::{Host, Url};

/// `bufio.MaxScanTokenSize`: an over-long line stops the scan (Go ignores the
/// scanner error, so the rest of the file is dropped).
const MAX_SCAN_TOKEN: usize = 64 * 1024;

const GO_USER_AGENT: &str = "Go-http-client/1.1";
const MAX_REDIRECTS: u32 = 10;

pub struct DomainSet {
    action: Arc<dyn Action>,
    source: String,
    domain_set: RwLock<Vec<Vec<u8>>>,
    loaded: AtomicBool,
}

impl DomainSet {
    pub fn new(
        rule: &config::Rule,
        recorder: Option<Arc<Recorder>>,
        target: ActionTarget,
    ) -> Option<Arc<dyn Rule>> {
        let action = super::new_action(rule, recorder, target)?;
        let domain_set = Arc::new(Self {
            action,
            source: rule.match_value.clone(),
            domain_set: RwLock::new(Vec::new()),
            loaded: AtomicBool::new(false),
        });

        // Load the list asynchronously to avoid blocking (Go starts a goroutine).
        let loader = Arc::clone(&domain_set);
        std::thread::spawn(move || {
            log::info!("loading domain set source={}", loader.source);
            match loader.load_domain_set() {
                Ok(()) => {
                    let count = loader
                        .domain_set
                        .read()
                        .unwrap_or_else(|error| error.into_inner())
                        .len();
                    log::info!("domain set loaded source={} count={}", loader.source, count);
                }
                Err(error) => {
                    log::error!(
                        "failed to load domain set source={} error={}",
                        loader.source,
                        error
                    );
                }
            }
        });

        Some(domain_set)
    }

    /// Loads the domain list synchronously (`loadDomainSet`).
    pub fn load_domain_set(&self) -> Result<(), String> {
        let data = if self.source.starts_with("http://") || self.source.starts_with("https://") {
            load_from_url(&self.source)?
        } else {
            fs::read(&self.source).map_err(|error| error.to_string())?
        };

        let domains = parse_domain_list(&data);
        let mut domain_set = self
            .domain_set
            .write()
            .unwrap_or_else(|error| error.into_inner());
        *domain_set = domains;
        self.loaded.store(true, Ordering::Relaxed);
        Ok(())
    }

    pub fn is_loaded(&self) -> bool {
        self.loaded.load(Ordering::Relaxed)
    }

    /// The parsed domains as raw bytes (invalid UTF-8 stays byte-exact like
    /// Go's `scanner.Text()` strings).
    pub fn domains(&self) -> Vec<Vec<u8>> {
        self.domain_set
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .clone()
    }
}

impl Rule for DomainSet {
    fn rule_type(&self) -> RuleType {
        RuleType::DomainSet
    }

    fn matches(&self, metadata: &mut Metadata) -> bool {
        let host = metadata.host();
        let domain_set = self
            .domain_set
            .read()
            .unwrap_or_else(|error| error.into_inner());
        // Go uses `strings.HasSuffix` on the raw string bytes.
        domain_set
            .iter()
            .any(|domain| host.as_bytes().ends_with(domain))
    }

    fn action(&self) -> Arc<dyn Action> {
        self.action.clone()
    }

    fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "type": self.rule_type().as_str(),
            "action": self.action.to_json(),
        })
    }
}

fn load_from_url(url: &str) -> Result<Vec<u8>, String> {
    let parsed = Url::parse(url).map_err(|error| error.to_string())?;
    let mut builder = ureq::AgentBuilder::new()
        .redirects(MAX_REDIRECTS)
        .user_agent(GO_USER_AGENT);
    if let Some(proxy) = proxy_for_url(&parsed) {
        let proxy = ureq::Proxy::new(&proxy).map_err(|error| error.to_string())?;
        builder = builder.proxy(proxy);
    }

    // Go reads the response body regardless of the status code.
    let response = match builder.build().get(url).call() {
        Ok(response) => response,
        Err(ureq::Error::Status(_, response)) => response,
        Err(error) => return Err(error.to_string()),
    };
    let mut data = Vec::new();
    response
        .into_reader()
        .read_to_end(&mut data)
        .map_err(|error| error.to_string())?;
    Ok(data)
}

/// Go's `http.ProxyFromEnvironment` selection: the scheme-specific variable
/// only; an HTTPS URL never falls back to `HTTP_PROXY` (or vice versa).
/// `NO_PROXY` and the built-in localhost/loopback bypass apply.
fn proxy_for_url(url: &Url) -> Option<String> {
    let host = match url.host()? {
        Host::Domain(domain) => domain.to_ascii_lowercase(),
        Host::Ipv4(address) => address.to_string(),
        Host::Ipv6(address) => address.to_string(),
    };
    if bypasses_proxy(&host, url.port_or_known_default()) {
        return None;
    }

    let scheme_names: &[&str] = match url.scheme() {
        "https" => &["HTTPS_PROXY", "https_proxy"],
        "http" => &["HTTP_PROXY", "http_proxy"],
        _ => return None,
    };
    let proxy = env_value(scheme_names)?;
    Some(normalize_proxy_url(&proxy))
}

fn env_value(names: &[&str]) -> Option<String> {
    names
        .iter()
        .find_map(|name| std::env::var(name).ok().filter(|value| !value.is_empty()))
}

fn normalize_proxy_url(proxy: &str) -> String {
    if proxy.contains("://") {
        proxy.to_string()
    } else {
        format!("http://{proxy}")
    }
}

fn bypasses_proxy(host: &str, port: Option<u16>) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    if let Ok(address) = IpAddr::from_str(host) {
        if address.is_loopback() {
            return true;
        }
    }
    let Some(port) = port else {
        return false;
    };
    let Some(no_proxy) = env_value(&["NO_PROXY", "no_proxy"]) else {
        return false;
    };
    no_proxy_matches(&no_proxy, host, port)
}

fn no_proxy_matches(no_proxy: &str, host: &str, port: u16) -> bool {
    for entry in no_proxy.split(',') {
        let entry = entry.trim();
        if entry.is_empty() {
            continue;
        }
        if entry == "*" {
            return true;
        }
        if let Some((network, prefix)) = entry.split_once('/') {
            if cidr_matches(host, network.trim(), prefix.trim()) {
                return true;
            }
            continue;
        }

        let (entry_host, entry_port) = split_host_port(entry);
        if let Some(entry_port) = entry_port {
            if entry_port != port {
                continue;
            }
        }
        let entry_host = entry_host.trim_matches(['[', ']']);
        if let Ok(address) = IpAddr::from_str(entry_host) {
            if IpAddr::from_str(host).ok() == Some(address) {
                return true;
            }
            continue;
        }
        let entry_host = entry_host.to_ascii_lowercase();
        if entry_host.is_empty() {
            continue;
        }
        // Go normalizes `*.example.com` to `.example.com`. A leading dot
        // matches subdomains only; a plain name also matches the bare host.
        let (pattern, match_host) = if let Some(rest) = entry_host.strip_prefix("*.") {
            (format!(".{rest}"), false)
        } else if entry_host.starts_with('.') {
            (entry_host, false)
        } else {
            (format!(".{entry_host}"), true)
        };
        if host.to_ascii_lowercase().ends_with(&pattern)
            || (match_host && host.eq_ignore_ascii_case(&pattern[1..]))
        {
            return true;
        }
    }
    false
}

fn split_host_port(entry: &str) -> (&str, Option<u16>) {
    if let Some(rest) = entry.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            let host = &rest[..end];
            let port = rest[end + 1..]
                .strip_prefix(':')
                .and_then(|port| port.parse().ok());
            return (host, port);
        }
    }
    // An unbracketed IPv6 literal has no port separator we can trust.
    if entry.matches(':').count() == 1 {
        if let Some((host, port)) = entry.rsplit_once(':') {
            if let Ok(port) = port.parse::<u16>() {
                return (host, Some(port));
            }
        }
    }
    (entry, None)
}

fn cidr_matches(host: &str, network: &str, prefix: &str) -> bool {
    let (Ok(address), Ok(network), Ok(prefix)) = (
        IpAddr::from_str(host),
        IpAddr::from_str(network.trim_matches(['[', ']'])),
        prefix.parse::<u8>(),
    ) else {
        return false;
    };
    match (address, network) {
        (IpAddr::V4(address), IpAddr::V4(network)) if prefix <= 32 => {
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - u32::from(prefix))
            };
            u32::from(address) & mask == u32::from(network) & mask
        }
        (IpAddr::V6(address), IpAddr::V6(network)) if prefix <= 128 => {
            let mask = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - u32::from(prefix))
            };
            u128::from(address) & mask == u128::from(network) & mask
        }
        _ => false,
    }
}

/// Parses a domain list, skipping empty lines and `#` comments.
///
/// `bufio.Scanner` uses `ScanLines` (which drops a trailing `\r`) and a 64 KiB
/// maximum token; a longer line makes `Scan` stop and the rest of the file is
/// silently ignored because Go does not check `scanner.Err()`.
fn parse_domain_list(data: &[u8]) -> Vec<Vec<u8>> {
    let mut domains = Vec::new();
    let mut start = 0;

    while start < data.len() {
        let (line, next) = match data[start..].iter().position(|&byte| byte == b'\n') {
            Some(end) => (&data[start..start + end], start + end + 1),
            None => (&data[start..], data.len()),
        };
        if line.len() >= MAX_SCAN_TOKEN {
            break;
        }
        let line = trim_space_bytes(line);
        if !line.is_empty() && !line.starts_with(b"#") {
            domains.push(line.to_vec());
        }
        start = next;
    }

    domains
}

/// `strings.TrimSpace` over bytes: Unicode whitespace when the line is valid
/// UTF-8, ASCII whitespace otherwise. Invalid bytes are never modified.
fn trim_space_bytes(line: &[u8]) -> &[u8] {
    let is_ascii_space = |byte: u8| matches!(byte, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c);
    let mut line = line;
    while let Some((first, rest)) = line.split_first() {
        if !is_ascii_space(*first) {
            break;
        }
        line = rest;
    }
    while let Some((last, rest)) = line.split_last() {
        if !is_ascii_space(*last) {
            break;
        }
        line = rest;
    }

    let Ok(text) = std::str::from_utf8(line) else {
        return line;
    };
    let trimmed_start = text.trim_start_matches(char::is_whitespace);
    let start = text.len() - trimmed_start.len();
    let end = start + trimmed_start.trim_end_matches(char::is_whitespace).len();
    &line[start..end]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parser_stops_at_go_scanner_limit() {
        let mut data = b"before.example\n".to_vec();
        data.extend(std::iter::repeat_n(b'a', MAX_SCAN_TOKEN));
        data.extend_from_slice(b"\nafter.example\n");

        let domains = parse_domain_list(&data);
        assert_eq!(domains, vec![b"before.example".to_vec()]);
    }

    #[test]
    fn parser_preserves_invalid_utf8() {
        let data = b"##\nbad\xff.example\r\nok.example\n";
        let domains = parse_domain_list(data);
        assert_eq!(
            domains,
            vec![b"bad\xff.example".to_vec(), b"ok.example".to_vec()]
        );
    }

    #[test]
    fn no_proxy_entries_match_like_go() {
        assert!(no_proxy_matches("example.com", "www.example.com", 80));
        assert!(no_proxy_matches("example.com:8080", "example.com", 8080));
        assert!(!no_proxy_matches("example.com:8080", "example.com", 80));
        assert!(no_proxy_matches("10.0.0.0/8", "10.1.2.3", 443));
        assert!(no_proxy_matches("*.local, localhost", "localhost", 80));
        assert!(!no_proxy_matches("badexample.com", "example.com", 80));
    }

    #[test]
    fn no_proxy_domain_patterns_match_like_go() {
        // A leading dot (or `*.`) matches subdomains only.
        assert!(!no_proxy_matches(".example.com", "example.com", 80));
        assert!(no_proxy_matches(".example.com", "www.example.com", 80));
        assert!(!no_proxy_matches("*.example.com", "example.com", 80));
        assert!(no_proxy_matches("*.example.com", "www.example.com", 80));
        // A plain name matches the bare host and subdomains.
        assert!(no_proxy_matches("example.com", "example.com", 80));
        assert!(no_proxy_matches("example.com", "www.example.com", 80));
    }

    #[test]
    fn proxy_selection_is_scheme_specific() {
        // Serialize the process environment because these variables are global.
        static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _guard = LOCK.lock().unwrap_or_else(|error| error.into_inner());
        let saved = [
            ("HTTP_PROXY", std::env::var("HTTP_PROXY").ok()),
            ("HTTPS_PROXY", std::env::var("HTTPS_PROXY").ok()),
            ("ALL_PROXY", std::env::var("ALL_PROXY").ok()),
            ("NO_PROXY", std::env::var("NO_PROXY").ok()),
        ];
        for name in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"] {
            std::env::remove_var(name);
        }

        assert_eq!(
            proxy_for_url(&Url::parse("https://example.com/list").unwrap()),
            None
        );

        std::env::set_var("HTTP_PROXY", "http://proxy.test:3128");
        assert_eq!(
            proxy_for_url(&Url::parse("http://example.com/list").unwrap()),
            Some("http://proxy.test:3128".to_string())
        );
        // No HTTPS -> HTTP_PROXY fallback.
        assert_eq!(
            proxy_for_url(&Url::parse("https://example.com/list").unwrap()),
            None
        );

        std::env::set_var("ALL_PROXY", "http://all.test:8080");
        // Go's `httpproxy` reads only HTTP_PROXY/HTTPS_PROXY/NO_PROXY.
        assert_eq!(
            proxy_for_url(&Url::parse("https://example.com/list").unwrap()),
            None
        );

        std::env::set_var("HTTPS_PROXY", "http://secure.test:3128");
        assert_eq!(
            proxy_for_url(&Url::parse("https://example.com/list").unwrap()),
            Some("http://secure.test:3128".to_string())
        );

        std::env::set_var("NO_PROXY", "example.com");
        assert_eq!(
            proxy_for_url(&Url::parse("http://example.com/list").unwrap()),
            None
        );

        for (name, value) in saved {
            match value {
                Some(value) => std::env::set_var(name, value),
                None => std::env::remove_var(name),
            }
        }
    }
}
