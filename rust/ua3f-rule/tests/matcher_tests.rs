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
fn dest_port_matches_the_uri_port() {
    let rule = make_rule("DEST-PORT", "", "8080");
    let matcher = DestPort::new(&rule, None, ActionTarget::Header).unwrap();
    assert_eq!(matcher.rule_type(), RuleType::DestPort);

    let mut request = metadata("example.com", "");
    assert!(matcher.matches(&mut request));

    let rule = make_rule("DEST-PORT", "", "80");
    let matcher = DestPort::new(&rule, None, ActionTarget::Header).unwrap();
    let mut request = metadata("example.com", "");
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
