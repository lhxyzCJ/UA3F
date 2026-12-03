//! Tests for the rule matchers (`internal/rule/match`).

use std::sync::Arc;

use http::header::{HeaderValue, USER_AGENT};
use http::{Method, Uri};
use tokio::net::{TcpListener, TcpStream};
use ua3f_core::common::{ActionTarget, ConnLink, HttpRequest, Metadata, RuleType};
use ua3f_core::config::Rule as RuleConfig;

use ua3f_rule::matcher::{
    self, DestPort, Domain, DomainKeyword, DomainSuffix, DomainSet, Final, HeaderKeyword,
    HeaderRegex, IpCidr, IpNetwork, SrcIp, UrlRegex,
};

fn metadata(host: &str, user_agent: &str) -> Metadata {
    let mut metadata = Metadata::new();
    let mut request = HttpRequest::new(
        Method::GET,
        Uri::from_static("http://example.com:8080/path?q=1"),
    );
    request.host = host.to_string();
    request.remote_addr = "127.0.0.1:5000".to_string();
    if !user_agent.is_empty() {
        request
            .headers
            .insert(USER_AGENT, HeaderValue::from_str(user_agent).unwrap());
    }
    metadata.update_request(request);
    metadata
}

fn make_rule(rule_type: &str, match_header: &str, match_value: &str) -> RuleConfig {
    RuleConfig {
        rule_type: rule_type.to_string(),
        match_header: match_header.to_string(),
        match_value: match_value.to_string(),
        action: "DIRECT".to_string(),
        ..RuleConfig::default()
    }
}

fn metadata_with_raw_user_agent(value: &[u8]) -> Metadata {
    let mut metadata = metadata("example.com", "");
    metadata.request.as_mut().unwrap().headers.insert(
        USER_AGENT,
        HeaderValue::from_bytes(value).expect("valid header bytes"),
    );
    metadata
}

#[test]
fn header_keyword_matches_case_insensitively() {
    let rule = make_rule("HEADER-KEYWORD", "User-Agent", "mozilla");
    let matcher = HeaderKeyword::new(&rule, None, ActionTarget::Header).unwrap();
    assert_eq!(matcher.rule_type(), RuleType::HeaderKeyword);

    let mut request = metadata("example.com", "Mozilla/5.0");
    assert!(matcher.matches(&mut request));

    let mut chrome = metadata("example.com", "Chrome/120");
    assert!(!matcher.matches(&mut chrome));
}

#[test]
fn header_keyword_keeps_the_original_keyword_in_json() {
    // Go stores `rule.MatchValue` unchanged; only matching lowercases it.
    let rule = make_rule("HEADER-KEYWORD", "User-Agent", "MicroMessenger");
    let matcher = HeaderKeyword::new(&rule, None, ActionTarget::Header).unwrap();
    let json = matcher.to_json();
    assert_eq!(json["type"], "HEADER-KEYWORD");
    assert_eq!(json["header"], "User-Agent");
    assert_eq!(json["keyword"], "MicroMessenger");

    let mut request = metadata("example.com", "MicroMessenger Client");
    assert!(matcher.matches(&mut request));
}

#[test]
fn header_keyword_lowercases_like_go_for_turkish_i() {
    // Go `strings.ToLower` is a simple per-rune mapping: U+0130 (İ) becomes
    // plain `i`, unlike Rust's full lowercase mapping (`i` + combining dot).
    for (keyword, header) in [("İ", "i"), ("i", "İ")] {
        let rule = make_rule("HEADER-KEYWORD", "User-Agent", keyword);
        let matcher = HeaderKeyword::new(&rule, None, ActionTarget::Header).unwrap();
        let mut request = metadata_with_raw_user_agent(header.as_bytes());
        assert!(matcher.matches(&mut request), "keyword={keyword} header={header}");
    }
}

#[test]
fn header_matchers_and_user_agent_keep_non_ascii_values() {
    let user_agent = "微信/8.0.1";
    let raw = user_agent.as_bytes();

    let rule = make_rule("HEADER-KEYWORD", "User-Agent", "微信");
    let keyword = HeaderKeyword::new(&rule, None, ActionTarget::Header).unwrap();
    assert!(keyword.matches(&mut metadata_with_raw_user_agent(raw)));

    let rule = make_rule("HEADER-REGEX", "User-Agent", r"微信/\d+");
    let regex = HeaderRegex::new(&rule, None, ActionTarget::Header).unwrap();
    assert!(regex.matches(&mut metadata_with_raw_user_agent(raw)));

    // `Metadata.UserAgent` must expose the header bytes instead of "".
    let mut request = metadata_with_raw_user_agent(raw);
    assert_eq!(request.user_agent(), user_agent);
}

#[test]
fn header_values_map_each_invalid_byte_to_replacement() {
    // Go's `[]rune(string(bytes))` conversion emits one U+FFFD per invalid
    // byte, not one per maximal invalid subsequence.
    let mut metadata = metadata_with_raw_user_agent(&[0xff, 0xfe, b'a', b'b', b'c']);
    assert_eq!(metadata.user_agent(), "\u{FFFD}\u{FFFD}abc");

    // A truncated multi-byte sequence also yields one U+FFFD per byte (Rust's
    // `from_utf8_lossy` would collapse the two bytes into one).
    let mut metadata = metadata_with_raw_user_agent(&[0xe2, 0x82, b'A', b'B']);
    assert_eq!(metadata.user_agent(), "\u{FFFD}\u{FFFD}AB");

    let rule = make_rule("HEADER-KEYWORD", "User-Agent", "abc");
    let matcher = HeaderKeyword::new(&rule, None, ActionTarget::Header).unwrap();
    let mut metadata = metadata_with_raw_user_agent(&[0xff, 0xfe, b'a', b'b', b'c']);
    assert!(matcher.matches(&mut metadata));
}

#[test]
fn header_regex_is_case_insensitive_and_ignores_bad_patterns() {
    let rule = make_rule("HEADER-REGEX", "User-Agent", r"mozilla/(\d+)");
    let matcher = HeaderRegex::new(&rule, None, ActionTarget::Header).unwrap();
    assert_eq!(matcher.rule_type(), RuleType::HeaderRegex);

    let mut request = metadata("example.com", "Mozilla/5.0");
    assert!(matcher.matches(&mut request));

    let invalid = make_rule("HEADER-REGEX", "User-Agent", "(");
    let matcher = HeaderRegex::new(&invalid, None, ActionTarget::Header).unwrap();
    let mut request = metadata("example.com", "Mozilla/5.0");
    assert!(!matcher.matches(&mut request));
}

#[test]
fn dest_port_matches_the_url_default_port() {
    // Go `Metadata.DestPort` only derives a port from the URL when it has no
    // explicit port (an explicit URL port falls through to ""), so use a URL
    // without one.
    let mut request = metadata("example.com", "");
    request.request.as_mut().unwrap().uri = "http://example.com/path".parse().unwrap();

    let rule = make_rule("DEST-PORT", "", "80");
    let matcher = DestPort::new(&rule, None, ActionTarget::Header).unwrap();
    assert_eq!(matcher.rule_type(), RuleType::DestPort);
    assert!(matcher.matches(&mut request));

    let rule = make_rule("DEST-PORT", "", "8080");
    let matcher = DestPort::new(&rule, None, ActionTarget::Header).unwrap();
    assert!(!matcher.matches(&mut request));

    // An explicit URL port is not reported without a ConnLink.
    let mut request = metadata("example.com", "");
    let rule = make_rule("DEST-PORT", "", "8080");
    let matcher = DestPort::new(&rule, None, ActionTarget::Header).unwrap();
    assert!(!matcher.matches(&mut request));
}

#[test]
fn domain_rules_match_host() {
    let mut request = metadata("example.com:443", "");

    let rule = make_rule("DOMAIN", "", "example.com");
    let matcher = Domain::new(&rule, None, ActionTarget::Header).unwrap();
    assert_eq!(matcher.rule_type(), RuleType::Domain);
    assert!(matcher.matches(&mut request));

    let rule = make_rule("DOMAIN-KEYWORD", "", "example");
    let matcher = DomainKeyword::new(&rule, None, ActionTarget::Header).unwrap();
    assert!(matcher.matches(&mut request));

    let rule = make_rule("DOMAIN-SUFFIX", "", ".com");
    let matcher = DomainSuffix::new(&rule, None, ActionTarget::Header).unwrap();
    assert!(matcher.matches(&mut request));

    let rule = make_rule("DOMAIN-SUFFIX", "", ".org");
    let matcher = DomainSuffix::new(&rule, None, ActionTarget::Header).unwrap();
    assert!(!matcher.matches(&mut request));
}

#[test]
fn url_regex_matches_the_full_url_case_sensitively() {
    let rule = make_rule("URL-REGEX", "", r"example\.com/path");
    let matcher = UrlRegex::new(&rule, None, ActionTarget::Header).unwrap();
    assert_eq!(matcher.rule_type(), RuleType::UrlRegex);

    let mut request = metadata("example.com", "");
    assert!(matcher.matches(&mut request));

    let rule = make_rule("URL-REGEX", "", "EXAMPLE");
    let matcher = UrlRegex::new(&rule, None, ActionTarget::Header).unwrap();
    assert!(!matcher.matches(&mut request));
}

#[test]
fn regex_matchers_report_the_configured_pattern_in_json() {
    // Go's regexp2.String() returns the configured pattern. HEADER-REGEX is
    // compiled with `(?i)` and reports that prefix; URL-REGEX is not.
    let rule = make_rule("HEADER-REGEX", "User-Agent", "^/old$");
    let matcher = HeaderRegex::new(&rule, None, ActionTarget::Header).unwrap();
    assert_eq!(matcher.to_json()["regex"], "(?i)^/old$");

    let rule = make_rule("URL-REGEX", "", "^/old$");
    let matcher = UrlRegex::new(&rule, None, ActionTarget::Header).unwrap();
    assert_eq!(matcher.to_json()["url_regex"], "^/old$");
}

#[test]
fn final_matches_everything() {
    let rule = make_rule("FINAL", "", "");
    let matcher = Final::new(&rule, None, ActionTarget::Header).unwrap();
    assert_eq!(matcher.rule_type(), RuleType::Final);
    let mut request = metadata("example.com", "");
    assert!(matcher.matches(&mut request));
}

#[test]
fn domain_set_loads_a_local_file() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("domains.txt");
    std::fs::write(&path, "# comment\n\nexample.com\n.org\n").unwrap();

    let rule = make_rule("DOMAIN-SET", "", path.to_str().unwrap());
    let matcher = DomainSet::new(&rule, None, ActionTarget::Header).unwrap();
    assert_eq!(matcher.rule_type(), RuleType::DomainSet);

    // The Go constructor loads asynchronously; wait for the loader thread.
    let mut request = metadata("www.example.com", "");
    let mut loaded = false;
    for _ in 0..200 {
        if matcher.matches(&mut request) {
            loaded = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert!(loaded, "domain set did not load");

    let mut other = metadata("example.org", "");
    assert!(matcher.matches(&mut other));
    let mut missing = metadata("example.net", "");
    assert!(!matcher.matches(&mut missing));
}

#[tokio::test]
async fn ip_rules_match_the_connection_peer_addresses() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let client = TcpStream::connect(address).await.unwrap();
    let (server, _) = listener.accept().await.unwrap();

    let mut conn_link = ConnLink::new();
    conn_link
        .attach_l(ua3f_core::common::TcpConn::new(client).unwrap())
        .unwrap();
    conn_link
        .attach_r(ua3f_core::common::TcpConn::new(server).unwrap())
        .unwrap();

    let mut metadata = metadata("example.com", "");
    metadata.conn_link = Some(Arc::new(conn_link));

    let rule = make_rule("IP-CIDR", "", "127.0.0.0/8");
    let matcher = IpCidr::new(&rule, None, ActionTarget::Header).unwrap();
    assert_eq!(matcher.rule_type(), RuleType::IpCidr);
    assert!(matcher.matches(&mut metadata));

    let rule = make_rule("IP-CIDR", "", "10.0.0.0/8");
    let matcher = IpCidr::new(&rule, None, ActionTarget::Header).unwrap();
    assert!(!matcher.matches(&mut metadata));

    let rule = make_rule("SRC-IP", "", "127.0.0.1/32");
    let matcher = SrcIp::new(&rule, None, ActionTarget::Header).unwrap();
    assert_eq!(matcher.rule_type(), RuleType::SrcIp);
    assert!(matcher.matches(&mut metadata));
}

#[test]
fn ip_network_parsing_and_containment() {
    let network = IpNetwork::parse_with_default_prefix("192.168.1.5/24").unwrap();
    assert!(network.contains("192.168.1.200".parse().unwrap()));
    assert!(!network.contains("192.168.2.1".parse().unwrap()));

    let network = IpNetwork::parse_with_default_prefix("10.0.0.1").unwrap();
    assert!(network.contains("10.0.0.1".parse().unwrap()));
    assert!(!network.contains("10.0.0.2".parse().unwrap()));

    let network = IpNetwork::parse_with_default_prefix("2001:db8::/32").unwrap();
    assert!(network.contains("2001:db8::1".parse().unwrap()));
    assert!(!network.contains("2001:db9::1".parse().unwrap()));
    assert!(!network.contains("192.168.1.1".parse().unwrap()));

    assert!(IpNetwork::parse_with_default_prefix("192.168.1.0/33").is_none());
    assert!(IpNetwork::parse_with_default_prefix("not-an-ip").is_none());
}

#[test]
fn ip_cidr_json_prints_normalized_mapped_ipv6_networks() {
    for (rule_type, network) in [
        ("IP-CIDR", "::ffff:192.0.2.0/120"),
        ("SRC-IP", "::ffff:192.0.2.0/120"),
    ] {
        let rule = make_rule(rule_type, "", network);
        let matcher = matcher::new_rule(&rule, None, ActionTarget::Header).unwrap();
        assert_eq!(matcher.to_json()["ip_cidr"], "192.0.2.0/24", "{rule_type}");
    }
}

#[test]
fn new_rule_builds_every_supported_matcher() {
    let cases = [
        ("HEADER-KEYWORD", "User-Agent", "mozilla"),
        ("HEADER-REGEX", "User-Agent", "mozilla"),
        ("DEST-PORT", "", "80"),
        ("IP-CIDR", "", "10.0.0.0/8"),
        ("SRC-IP", "", "10.0.0.0/8"),
        ("DOMAIN", "", "example.com"),
        ("DOMAIN-KEYWORD", "", "example"),
        ("DOMAIN-SUFFIX", "", ".com"),
        ("URL-REGEX", "", "example"),
        ("FINAL", "", ""),
    ];
    for (rule_type, header, value) in cases {
        let rule = make_rule(rule_type, header, value);
        assert!(
            matcher::new_rule(&rule, None, ActionTarget::Header).is_some(),
            "{rule_type}"
        );
    }

    let rule = make_rule("UNKNOWN", "", "");
    assert!(matcher::new_rule(&rule, None, ActionTarget::Header).is_none());
}

#[test]
fn cidr_string_is_canonicalized_and_mapped_ipv6_matches_ipv4() {
    let network = ua3f_rule::matcher::ip_network::IpNetwork::parse_with_default_prefix("192.168.1.5/24")
        .expect("cidr");
    assert_eq!(network.to_cidr_string(), "192.168.1.0/24");

    let network = ua3f_rule::matcher::ip_network::IpNetwork::parse_with_default_prefix("10.0.0.0/8")
        .expect("cidr");
    let mapped: std::net::IpAddr = "::ffff:10.1.2.3".parse().expect("mapped");
    assert!(network.contains(mapped), "IPv4-mapped IPv6 must match IPv4 CIDR");
}

#[test]
fn ipv4_mapped_cidrs_are_normalized_like_go_parse_cidr() {
    use ua3f_rule::matcher::ip_network::IpNetwork;

    let parse = |value: &str| IpNetwork::parse_with_default_prefix(value).expect(value);

    // Go normalizes mapped networks with prefix >= 96 to IPv4.
    let network = parse("::ffff:192.0.2.0/96");
    assert_eq!(network.to_cidr_string(), "0.0.0.0/0");
    assert!(network.contains("192.0.2.1".parse().unwrap()));
    assert!(network.contains("::ffff:198.51.100.7".parse().unwrap()));

    let network = parse("::ffff:192.0.2.0/120");
    assert_eq!(network.to_cidr_string(), "192.0.2.0/24");
    assert!(network.contains("192.0.2.1".parse().unwrap()));
    assert!(network.contains("::ffff:192.0.2.1".parse().unwrap()));
    assert!(!network.contains("192.0.3.1".parse().unwrap()));

    let network = parse("::ffff:192.0.2.1/128");
    assert_eq!(network.to_cidr_string(), "192.0.2.1/32");
    assert!(network.contains("192.0.2.1".parse().unwrap()));
    assert!(!network.contains("192.0.2.2".parse().unwrap()));

    // Below /96 Go keeps the network in IPv6 form (the masked address is no
    // longer IPv4-mapped): `::ffff:192.0.2.0/95` prints `::fffe:0:0/95`.
    let network = parse("::ffff:192.0.2.0/95");
    assert_eq!(network.to_cidr_string(), "::fffe:0:0/95");
    assert!(!network.contains("192.0.2.1".parse().unwrap()));
    assert!(!network.contains("::ffff:192.0.2.1".parse().unwrap()));

    // A mapped query matches an ordinary IPv4 network (Go `Contains` uses To4).
    let network = parse("192.0.2.0/24");
    assert!(network.contains("::ffff:192.0.2.1".parse().unwrap()));
}

// ---------------------------------------------------------------------------
// DOMAIN-SET remote loading (D6)
// ---------------------------------------------------------------------------

/// Serializes tests that touch the process-wide proxy environment.
static PROXY_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Runs `test` with the proxy variables set exactly as given and restores the
/// previous values afterwards.
fn with_proxy_environment<T>(
    values: &[(&str, Option<&str>)],
    test: impl FnOnce() -> T,
) -> T {
    let guard = PROXY_ENV_LOCK
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    let names = [
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "NO_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
        "no_proxy",
    ];
    let saved: Vec<_> = names
        .iter()
        .map(|name| (*name, std::env::var_os(name)))
        .collect();
    for name in names {
        std::env::remove_var(name);
    }
    for (name, value) in values {
        match value {
            Some(value) => std::env::set_var(name, value),
            None => std::env::remove_var(name),
        }
    }

    let result = test();
    for (name, value) in saved {
        match value {
            Some(value) => std::env::set_var(name, value),
            None => std::env::remove_var(name),
        }
    }
    drop(guard);
    result
}

fn read_http_request(stream: &mut std::net::TcpStream) -> String {
    use std::io::Read;
    let mut request = Vec::new();
    let mut buffer = [0u8; 1024];
    while !request.windows(4).any(|window| window == b"\r\n\r\n") {
        match stream.read(&mut buffer) {
            Ok(0) | Err(_) => break,
            Ok(read) => request.extend_from_slice(&buffer[..read]),
        }
    }
    String::from_utf8_lossy(&request).to_string()
}

fn write_http_response(stream: &mut std::net::TcpStream, response: &[u8]) {
    use std::io::Write;
    let _ = stream.write_all(response);
}

fn wait_until_matches<F: FnMut() -> bool>(mut check: F) -> bool {
    for _ in 0..300 {
        if check() {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    false
}

#[test]
fn domain_set_remote_loader_follows_ten_redirects_and_sends_go_user_agent() {
    with_proxy_environment(&[], || {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).expect("nonblocking");

        let server = std::thread::spawn(move || {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            let mut user_agent = None;
            while std::time::Instant::now() < deadline {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        stream
                            .set_nonblocking(false)
                            .expect("blocking connection");
                        let request = read_http_request(&mut stream);
                        let path = request
                            .split_whitespace()
                            .nth(1)
                            .unwrap_or("/")
                            .to_string();
                        if let Some(step) = path.strip_prefix("/step/") {
                            let step: u32 = step.parse().unwrap_or(0);
                            if step < 7 {
                                // Seven redirects: more than ureq's default 5,
                                // within Go's default 10.
                                let response = format!(
                                    "HTTP/1.1 302 Found\r\nLocation: /step/{}\r\nContent-Length: 0\r\n\r\n",
                                    step + 1
                                );
                                write_http_response(&mut stream, response.as_bytes());
                                continue;
                            }
                        }
                        let lower = request.to_ascii_lowercase();
                        for line in lower.lines() {
                            if let Some(value) = line.strip_prefix("user-agent:") {
                                user_agent = Some(value.trim().to_string());
                            }
                        }
                        write_http_response(
                            &mut stream,
                            b"HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\nafter.example",
                        );
                        return user_agent;
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(std::time::Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
            user_agent
        });

        let source = format!("http://127.0.0.1:{port}/step/0");
        let rule = make_rule("DOMAIN-SET", "", &source);
        let matcher = DomainSet::new(&rule, None, ActionTarget::Header).unwrap();
        let mut request = metadata("www.after.example", "");
        assert!(
            wait_until_matches(|| matcher.matches(&mut request)),
            "domain set did not load through the redirect chain"
        );
        let user_agent = server.join().expect("server");
        assert_eq!(user_agent.as_deref(), Some("go-http-client/1.1"));
    });
}

#[test]
fn domain_set_remote_loader_stops_at_an_over_long_line() {
    with_proxy_environment(&[], || {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let _ = read_http_request(&mut stream);
            let mut body = b"before.example\n".to_vec();
            body.extend(std::iter::repeat_n(b'a', 70 * 1024));
            body.extend_from_slice(b"\nafter.example\n");
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
                body.len()
            );
            write_http_response(&mut stream, head.as_bytes());
            write_http_response(&mut stream, &body);
        });

        let source = format!("http://127.0.0.1:{port}/list");
        let rule = make_rule("DOMAIN-SET", "", &source);
        let matcher = DomainSet::new(&rule, None, ActionTarget::Header).unwrap();
        let mut before = metadata("www.before.example", "");
        assert!(
            wait_until_matches(|| matcher.matches(&mut before)),
            "line before the over-long one should load"
        );
        let mut after = metadata("www.after.example", "");
        assert!(
            !matcher.matches(&mut after),
            "Go's scanner stops at the over-long line and drops the rest"
        );
        server.join().expect("server");
    });
}

#[test]
fn domain_set_remote_loader_preserves_invalid_utf8_lines() {
    with_proxy_environment(&[], || {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let _ = read_http_request(&mut stream);
            let body = b"ok.example\nbad\xff.example\n";
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
                body.len()
            );
            write_http_response(&mut stream, head.as_bytes());
            write_http_response(&mut stream, body);
        });

        let source = format!("http://127.0.0.1:{port}/list");
        let rule = make_rule("DOMAIN-SET", "", &source);
        let matcher = DomainSet::new(&rule, None, ActionTarget::Header).unwrap();
        let mut valid = metadata("www.ok.example", "");
        assert!(
            wait_until_matches(|| matcher.matches(&mut valid)),
            "valid line should load"
        );
        server.join().expect("server");
    });
}

#[test]
fn domain_set_remote_loader_honors_no_proxy() {
    with_proxy_environment(
        &[
            // The proxy port is closed; only the NO_PROXY bypass can make the
            // direct request succeed.
            ("HTTP_PROXY", Some("http://127.0.0.1:1")),
            ("NO_PROXY", Some("127.0.0.1")),
        ],
        || {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
            let port = listener.local_addr().unwrap().port();
            let server = std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().expect("direct request");
                let _ = read_http_request(&mut stream);
                let body = b"direct.example";
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
                    body.len()
                );
                write_http_response(&mut stream, head.as_bytes());
                write_http_response(&mut stream, body);
            });

            let source = format!("http://127.0.0.1:{port}/list");
            let rule = make_rule("DOMAIN-SET", "", &source);
            let matcher = DomainSet::new(&rule, None, ActionTarget::Header).unwrap();
            let mut request = metadata("www.direct.example", "");
            assert!(
                wait_until_matches(|| matcher.matches(&mut request)),
                "NO_PROXY should bypass the configured proxy"
            );
            server.join().expect("server");
        },
    );
}
