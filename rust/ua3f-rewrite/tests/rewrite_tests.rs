//! Port of Go `internal/rewrite/rule_test.go` plus the Direct, Global and
//! Packet rewriters.

use std::io;
use std::sync::{Arc, Mutex};

use http::{HeaderValue, Method};
use ua3f_core::common::connlink::ConnWriter;
use ua3f_core::common::wire::{encode_ip_tcp, Ipv4Header, TcpHeader};
use ua3f_core::common::{
    ActionType, ConnLink, HttpRequest, Metadata, NfAttribute, Packet, Rewriter,
};
use ua3f_core::config::{Config, RewriteMode, Rule as RuleConfig, ServerMode};
use ua3f_rewrite::rewrite::new_rewriter;

fn rule(rule_type: &str, action: &str) -> RuleConfig {
    RuleConfig {
        rule_type: rule_type.to_string(),
        action: action.to_string(),
        ..RuleConfig::default()
    }
}

fn rule_request(rule_type: &str, action: &str) -> RuleConfig {
    let mut rule = rule(rule_type, action);
    rule.rewrite_direction = "REQUEST".to_string();
    rule
}

fn make_metadata(method: Method, uri: &str) -> Metadata {
    let mut request = HttpRequest::new(method, uri.parse().unwrap());
    request.host = "example.com".to_string();
    request.remote_addr = "127.0.0.1:12345".to_string();
    let mut metadata = Metadata::new();
    metadata.update_request(request);
    metadata
}

fn user_agent(metadata: &Metadata) -> String {
    metadata
        .request
        .as_ref()
        .unwrap()
        .headers
        .get(http::header::USER_AGENT)
        .map(|value| value.to_str().unwrap().to_string())
        .unwrap_or_default()
}

#[derive(Clone, Default)]
struct CaptureWriter {
    bytes: Arc<Mutex<Vec<u8>>>,
}

impl CaptureWriter {
    fn bytes(&self) -> Vec<u8> {
        self.bytes.lock().unwrap().clone()
    }
}

impl io::Write for CaptureWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.bytes.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn conn_link_with_capture() -> (Arc<ConnLink>, CaptureWriter) {
    let capture = CaptureWriter::default();
    let mut link = ConnLink::new();
    link.l_writer = Some(Arc::new(Mutex::new(capture.clone())) as Arc<dyn ConnWriter>);
    (Arc::new(link), capture)
}

#[test]
fn direct_rewriter_leaves_the_request_untouched() {
    let cfg = Config {
        rewrite_mode: RewriteMode::Direct,
        ..Config::default()
    };
    let rewriter = new_rewriter(&cfg, None).unwrap();
    let mut metadata = make_metadata(Method::GET, "http://example.com/");
    metadata.request.as_mut().unwrap().headers.insert(
        http::header::USER_AGENT,
        HeaderValue::from_static("Mozilla/5.0"),
    );

    let decision = rewriter.rewrite_request(&mut metadata);

    assert_eq!(user_agent(&metadata), "Mozilla/5.0");
    assert_eq!(
        decision.action.as_ref().unwrap().action_type(),
        ActionType::Direct
    );
    assert!(!decision.redirect);
    assert!(!rewriter.serve_request());
}

#[test]
fn global_rewriter_rewrites_matching_user_agents() {
    let cfg = Config {
        rewrite_mode: RewriteMode::Global,
        user_agent: "curl/8.0".to_string(),
        user_agent_regex: "Mozilla".to_string(),
        ..Config::default()
    };
    let rewriter = new_rewriter(&cfg, None).unwrap();

    let mut metadata = make_metadata(Method::GET, "http://example.com/");
    metadata.request.as_mut().unwrap().headers.insert(
        http::header::USER_AGENT,
        HeaderValue::from_static("Mozilla/5.0"),
    );
    let decision = rewriter.rewrite_request(&mut metadata);
    assert_eq!(user_agent(&metadata), "curl/8.0");
    assert!(!decision.need_cache);
    assert_eq!(
        decision.action.as_ref().unwrap().action_type(),
        ActionType::Replace
    );

    // Whitelisted User-Agents are kept and cached.
    let mut metadata = make_metadata(Method::GET, "http://example.com/");
    metadata.request.as_mut().unwrap().headers.insert(
        http::header::USER_AGENT,
        HeaderValue::from_static("Go-http-client/1.1"),
    );
    let decision = rewriter.rewrite_request(&mut metadata);
    assert_eq!(user_agent(&metadata), "Go-http-client/1.1");
    assert!(decision.need_cache);
    assert!(!decision.need_skip);

    // Valve/Steam is additionally skipped.
    let mut metadata = make_metadata(Method::GET, "http://example.com/");
    metadata.request.as_mut().unwrap().headers.insert(
        http::header::USER_AGENT,
        HeaderValue::from_static("Valve/Steam HTTP Client 1.0"),
    );
    let decision = rewriter.rewrite_request(&mut metadata);
    assert_eq!(user_agent(&metadata), "Valve/Steam HTTP Client 1.0");
    assert!(decision.need_cache);
    assert!(decision.need_skip);

    // Non-matching User-Agents are kept.
    let mut metadata = make_metadata(Method::GET, "http://example.com/");
    metadata.request.as_mut().unwrap().headers.insert(
        http::header::USER_AGENT,
        HeaderValue::from_static("Chrome/1.0"),
    );
    let decision = rewriter.rewrite_request(&mut metadata);
    assert_eq!(user_agent(&metadata), "Chrome/1.0");
    assert_eq!(
        decision.action.as_ref().unwrap().action_type(),
        ActionType::Direct
    );
}

#[test]
fn global_rewriter_keeps_empty_user_agents() {
    let cfg = Config {
        rewrite_mode: RewriteMode::Global,
        user_agent: "curl/8.0".to_string(),
        ..Config::default()
    };
    let rewriter = new_rewriter(&cfg, None).unwrap();
    let mut metadata = make_metadata(Method::GET, "http://example.com/");

    let decision = rewriter.rewrite_request(&mut metadata);

    assert_eq!(user_agent(&metadata), "");
    assert_eq!(
        decision.action.as_ref().unwrap().action_type(),
        ActionType::Direct
    );
}

#[test]
fn global_rewriter_supports_partial_replacement() {
    let cfg = Config {
        rewrite_mode: RewriteMode::Global,
        user_agent: "UA$1".to_string(),
        user_agent_regex: "Mozilla/(\\d+)".to_string(),
        user_agent_partial_replace: true,
        ..Config::default()
    };
    let rewriter = new_rewriter(&cfg, None).unwrap();
    let mut metadata = make_metadata(Method::GET, "http://example.com/");
    metadata.request.as_mut().unwrap().headers.insert(
        http::header::USER_AGENT,
        HeaderValue::from_static("Mozilla/5.0"),
    );

    rewriter.rewrite_request(&mut metadata);

    assert_eq!(user_agent(&metadata), "UA5.0");
}

#[test]
fn global_rewriter_handles_non_ascii_user_agents() {
    let cfg = Config {
        rewrite_mode: RewriteMode::Global,
        user_agent: "淘宝".to_string(),
        user_agent_regex: "微信".to_string(),
        user_agent_partial_replace: true,
        ..Config::default()
    };
    let rewriter = new_rewriter(&cfg, None).unwrap();

    let mut metadata = make_metadata(Method::GET, "http://example.com/");
    metadata.request.as_mut().unwrap().headers.insert(
        http::header::USER_AGENT,
        HeaderValue::from_bytes("微信/8.0".as_bytes()).unwrap(),
    );

    let decision = rewriter.rewrite_request(&mut metadata);

    assert_eq!(
        decision.action.as_ref().unwrap().action_type(),
        ActionType::ReplaceRegex
    );
    assert_eq!(
        metadata.request.as_ref().unwrap().headers[http::header::USER_AGENT].as_bytes(),
        "淘宝/8.0".as_bytes()
    );
}

#[test]
fn body_stage_errors_honor_the_action_continue_flag() {
    // Rule 1 is a response-body REPLACE-REGEX; with no response it errors.
    // Rule 2 is a response-body REJECT that must still run when rule 1 has
    // `continue: true` (Go returns `(r.contine, err)` from the action).
    for (contine, expected) in [(true, ActionType::Reject), (false, ActionType::Direct)] {
        let mut cfg = Config {
            rewrite_mode: RewriteMode::Rule,
            ..Config::default()
        };

        let mut failing = rule_request("FINAL", "REPLACE-REGEX");
        failing.rewrite_direction = "RESPONSE".to_string();
        failing.rewrite_regex = "x".to_string();
        failing.rewrite_value = "y".to_string();
        failing.continue_ = contine;

        let mut reject = rule_request("FINAL", "REJECT");
        reject.rewrite_direction = "RESPONSE".to_string();

        cfg.body_rules = vec![failing, reject];

        let rewriter = new_rewriter(&cfg, None).unwrap();
        let mut metadata = make_metadata(Method::GET, "http://example.com/");
        // A request but no response: the body action returns "response is nil".
        let decision = rewriter.rewrite_response(&mut metadata);

        assert_eq!(
            decision.action.as_ref().unwrap().action_type(),
            expected,
            "continue={contine}"
        );
    }
}

#[test]
fn rule_rewriter_stops_on_terminal_actions() {
    for stage in ["body", "header"] {
        for terminal in [ActionType::Drop, ActionType::Reject] {
            for later_rules in [false, true] {
                let mut cfg = Config {
                    rewrite_mode: RewriteMode::Rule,
                    ..Config::default()
                };
                let mut stop = rule_request("FINAL", terminal.as_str());
                stop.continue_ = true;
                if stage == "body" {
                    cfg.body_rules = vec![stop];
                } else {
                    cfg.header_rules = vec![stop];
                }
                if later_rules {
                    let mut later = rule_request("FINAL", "REPLACE");
                    later.rewrite_header = "X-Later".to_string();
                    later.rewrite_value = "executed".to_string();
                    if stage == "body" {
                        cfg.header_rules = vec![later];
                    } else {
                        cfg.header_rules.push(later);
                    }
                    let mut redirect = rule_request("FINAL", "REDIRECT-HEADER");
                    redirect.rewrite_regex = "/echo".to_string();
                    redirect.rewrite_value = "/later".to_string();
                    cfg.url_redirect_rules = vec![redirect];
                }

                let rewriter = new_rewriter(&cfg, None).unwrap();
                let mut metadata = make_metadata(Method::GET, "http://example.com/echo");
                let decision = rewriter.rewrite_request(&mut metadata);

                assert_eq!(
                    decision.action.as_ref().unwrap().action_type(),
                    terminal,
                    "stage={stage} later_rules={later_rules}"
                );
                assert!(!decision.redirect);
                assert!(metadata
                    .request
                    .as_ref()
                    .unwrap()
                    .headers
                    .get("X-Later")
                    .is_none());
                assert_eq!(metadata.request.as_ref().unwrap().uri.path(), "/echo");
            }
        }
    }
}

#[test]
fn unmatched_drop_allows_later_rewrites() {
    let mut cfg = Config {
        rewrite_mode: RewriteMode::Rule,
        ..Config::default()
    };
    let mut drop_rule = rule_request("HEADER-KEYWORD", "DROP");
    drop_rule.match_header = "X-Block".to_string();
    drop_rule.match_value = "yes".to_string();
    cfg.header_rules = vec![drop_rule];

    let mut body_rule = rule_request("FINAL", "REPLACE-REGEX");
    body_rule.rewrite_regex = "original".to_string();
    body_rule.rewrite_value = "rewritten".to_string();
    cfg.body_rules = vec![body_rule];

    let mut header_rule = rule_request("FINAL", "REPLACE");
    header_rule.rewrite_header = "X-Later".to_string();
    header_rule.rewrite_value = "executed".to_string();
    cfg.header_rules.push(header_rule);

    let mut redirect = rule_request("FINAL", "REDIRECT-HEADER");
    redirect.rewrite_regex = "/echo".to_string();
    redirect.rewrite_value = "/later".to_string();
    cfg.url_redirect_rules = vec![redirect];

    let rewriter = new_rewriter(&cfg, None).unwrap();
    let mut metadata = make_metadata(Method::POST, "http://example.com/echo");
    metadata.request.as_mut().unwrap().body = Some(b"original".to_vec());

    let decision = rewriter.rewrite_request(&mut metadata);

    assert_ne!(
        decision.action.as_ref().unwrap().action_type(),
        ActionType::Drop
    );
    assert_eq!(
        metadata
            .request
            .as_ref()
            .unwrap()
            .headers
            .get("X-Later")
            .unwrap(),
        "executed"
    );
    assert_eq!(metadata.request.as_ref().unwrap().uri.path(), "/later");
    assert_eq!(metadata.request_body(false).unwrap(), b"rewritten");
}

#[test]
fn url_rules_run_after_the_header_stage() {
    // Mirrors Go `TestURLRulesAfterHeaderStage`.
    #[derive(Clone, Copy)]
    enum Headers {
        UrlOnly,
        UnmatchedHeader,
        ResponseHeaderOnly,
        ContinuedHeaderExhausted,
    }

    let cases = [
        (Headers::UrlOnly, false),
        (Headers::UnmatchedHeader, false),
        (Headers::ResponseHeaderOnly, false),
        (Headers::ContinuedHeaderExhausted, true),
    ];

    for (case, added) in cases {
        for matched in [false, true] {
            let mut cfg = Config {
                rewrite_mode: RewriteMode::Rule,
                ..Config::default()
            };

            cfg.header_rules = match case {
                Headers::UrlOnly => Vec::new(),
                Headers::UnmatchedHeader => {
                    let mut header_rule = rule_request("HEADER-KEYWORD", "DIRECT");
                    header_rule.match_header = "X-Match".to_string();
                    header_rule.match_value = "yes".to_string();
                    vec![header_rule]
                }
                Headers::ResponseHeaderOnly => {
                    let mut header_rule = rule_request("FINAL", "REPLACE");
                    header_rule.rewrite_direction = "RESPONSE".to_string();
                    header_rule.rewrite_header = "X-Response".to_string();
                    header_rule.rewrite_value = "unused".to_string();
                    vec![header_rule]
                }
                Headers::ContinuedHeaderExhausted => {
                    let mut header_rule = rule_request("FINAL", "ADD");
                    header_rule.rewrite_header = "X-Added".to_string();
                    header_rule.rewrite_value = "once".to_string();
                    header_rule.continue_ = true;
                    vec![header_rule]
                }
            };

            let mut redirect = rule_request("URL-REGEX", "REDIRECT-HEADER");
            redirect.match_value = "/echo$".to_string();
            redirect.rewrite_regex = "/echo$".to_string();
            redirect.rewrite_value = "/destination".to_string();
            cfg.url_redirect_rules = vec![redirect];

            let rewriter = new_rewriter(&cfg, None).unwrap();
            let path = if matched { "/echo" } else { "/other" };
            let mut metadata = make_metadata(Method::GET, &format!("http://example.com{path}"));

            let decision = rewriter.rewrite_request(&mut metadata);

            let request = metadata.request.as_ref().unwrap();
            if matched {
                assert_eq!(request.uri.path(), "/destination");
                assert!(decision.matched_rule.is_some());
                assert_eq!(
                    decision.action.as_ref().unwrap().action_type(),
                    ActionType::RedirectHeader
                );
                assert!(!decision.redirect);
            } else {
                assert_eq!(request.uri.path(), path);
                assert!(decision.matched_rule.is_none());
                assert_eq!(
                    decision.action.as_ref().unwrap().action_type(),
                    ActionType::Direct
                );
                assert!(!decision.redirect);
            }

            let values: Vec<&str> = request
                .headers
                .get_all("X-Added")
                .iter()
                .map(|value| value.to_str().unwrap())
                .collect();
            if added {
                assert_eq!(values, ["once"]);
            }
        }
    }
}

#[test]
fn url_only_redirects_write_the_response_and_stop_forwarding() {
    let cases = [
        (ActionType::Redirect302, "HTTP/1.1 302 Found"),
        (ActionType::Redirect307, "HTTP/1.1 307 Temporary Redirect"),
    ];

    for (action, prefix) in cases {
        let mut cfg = Config {
            rewrite_mode: RewriteMode::Rule,
            ..Config::default()
        };
        let mut redirect = rule_request("FINAL", action.as_str());
        redirect.rewrite_regex = "/echo$".to_string();
        redirect.rewrite_value = "/destination".to_string();
        cfg.url_redirect_rules = vec![redirect];

        let rewriter = new_rewriter(&cfg, None).unwrap();
        let (link, capture) = conn_link_with_capture();
        let mut metadata = make_metadata(Method::GET, "http://example.com/echo");
        metadata.conn_link = Some(link);

        let decision = rewriter.rewrite_request(&mut metadata);

        assert!(decision.redirect);
        assert!(decision.matched_rule.is_some());
        let written = String::from_utf8(capture.bytes()).unwrap();
        assert!(written.starts_with(prefix), "written={written}");
        assert!(written.contains("Location: http://example.com/destination\r\n"));
        assert!(written.contains("Content-Length: 0\r\n"));
        assert_eq!(metadata.request.as_ref().unwrap().uri.path(), "/echo");
    }
}

#[test]
fn url_actions_without_a_response_keep_forwarding() {
    for action in [
        ActionType::Direct,
        ActionType::Redirect302,
        ActionType::Redirect307,
        ActionType::RedirectHeader,
    ] {
        let mut cfg = Config {
            rewrite_mode: RewriteMode::Rule,
            ..Config::default()
        };
        let mut redirect = rule_request("FINAL", action.as_str());
        redirect.rewrite_regex = "/absent$".to_string();
        redirect.rewrite_value = "/destination".to_string();
        cfg.url_redirect_rules = vec![redirect];

        let rewriter = new_rewriter(&cfg, None).unwrap();
        let (link, capture) = conn_link_with_capture();
        let mut metadata = make_metadata(Method::GET, "http://example.com/echo");
        metadata.conn_link = Some(link);

        let decision = rewriter.rewrite_request(&mut metadata);

        assert!(!decision.redirect);
        assert!(capture.bytes().is_empty());
        assert_eq!(metadata.request.as_ref().unwrap().uri.path(), "/echo");
    }
}

#[test]
fn rule_rewriter_exposes_rules_and_serve_flags() {
    let mut cfg = Config {
        rewrite_mode: RewriteMode::Rule,
        ..Config::default()
    };
    let mut header_rule = rule_request("FINAL", "REPLACE");
    header_rule.rewrite_header = "X-Test".to_string();
    header_rule.rewrite_value = "1".to_string();
    cfg.header_rules = vec![header_rule];

    let mut body_rule = rule_request("FINAL", "REPLACE-REGEX");
    body_rule.rewrite_regex = "a".to_string();
    body_rule.rewrite_value = "b".to_string();
    cfg.body_rules = vec![body_rule];

    let mut url_rule = rule_request("FINAL", "REDIRECT-HEADER");
    url_rule.rewrite_regex = "/a".to_string();
    url_rule.rewrite_value = "/b".to_string();
    cfg.url_redirect_rules = vec![url_rule];

    let rewriter = new_rewriter(&cfg, None).unwrap();

    assert!(rewriter.serve_request());
    assert!(!rewriter.serve_response());
    assert_eq!(rewriter.header_rules().len(), 1);
    assert_eq!(rewriter.body_rules().len(), 1);
    assert_eq!(rewriter.redirect_rules().len(), 1);
}

#[test]
fn new_rewriter_dispatches_on_mode() {
    let nfqueue = Config {
        server_mode: ServerMode::Nfqueue,
        ..Config::default()
    };
    let rewriter = new_rewriter(&nfqueue, None).unwrap();
    assert!(rewriter.serve_request());
    assert!(!rewriter.serve_response());

    let direct = Config {
        rewrite_mode: RewriteMode::Direct,
        ..Config::default()
    };
    let rewriter = new_rewriter(&direct, None).unwrap();
    assert!(!rewriter.serve_request());

    let global = Config {
        rewrite_mode: RewriteMode::Global,
        ..Config::default()
    };
    let rewriter = new_rewriter(&global, None).unwrap();
    assert!(rewriter.serve_request());
    assert!(!rewriter.serve_response());
}

fn tcp_header(seq: u32) -> TcpHeader {
    TcpHeader {
        src_port: 12345,
        dst_port: 80,
        seq,
        ack: 0,
        data_offset: 5,
        ns: false,
        flags: TcpHeader::PSH | TcpHeader::ACK,
        window: 65535,
        checksum: 0,
        urgent: 0,
        options: Vec::new(),
    }
}

fn ipv4_header() -> Ipv4Header {
    Ipv4Header {
        version: 4,
        ihl: 5,
        tos: 0,
        total_length: 0,
        identification: 0,
        flags_fragment: 0x4000,
        ttl: 64,
        protocol: 6,
        checksum: 0,
        src: [10, 0, 0, 1].into(),
        dst: [10, 0, 0, 2].into(),
        options: Vec::new(),
    }
}

fn packet_metadata(http_payload: &[u8]) -> Metadata {
    let bytes = encode_ip_tcp(Some(&ipv4_header()), None, &tcp_header(1000), http_payload).unwrap();
    let mut metadata = Metadata::new();
    metadata.packet = Some(Box::new(Packet::new(NfAttribute::new(bytes)).unwrap()));
    metadata
}

fn packet_payload(metadata: &Metadata) -> String {
    String::from_utf8_lossy(&metadata.packet.as_ref().unwrap().payload).into_owned()
}

fn packet_rewriter(partial_replace: bool) -> Arc<dyn Rewriter> {
    let cfg = Config {
        server_mode: ServerMode::Nfqueue,
        rewrite_mode: RewriteMode::Global,
        user_agent: "curl/8.0".to_string(),
        user_agent_partial_replace: partial_replace,
        ..Config::default()
    };
    new_rewriter(&cfg, None).unwrap()
}

#[test]
fn packet_rewriter_replaces_the_user_agent_in_place() {
    let rewriter = packet_rewriter(false);
    let mut metadata =
        packet_metadata(b"GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: Mozilla/5.0\r\n\r\n");

    let decision = rewriter.rewrite_request(&mut metadata);

    assert!(decision.modified);
    assert!(decision.has_ua);
    assert!(!decision.need_skip);
    assert!(packet_payload(&metadata).contains("User-Agent: curl/8.0   \r\n"));
}

#[test]
fn packet_rewriter_skips_valve_steam_user_agents() {
    let rewriter = packet_rewriter(false);
    let mut metadata = packet_metadata(
        b"GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: Valve/Steam HTTP Client 1.0\r\n\r\n",
    );

    let decision = rewriter.rewrite_request(&mut metadata);

    assert!(decision.need_skip);
    assert!(!decision.modified);
    assert!(packet_payload(&metadata).contains("Valve/Steam HTTP Client 1.0"));
}

#[test]
fn packet_rewriter_reports_unterminated_and_missing_user_agents() {
    let rewriter = packet_rewriter(false);

    let mut metadata =
        packet_metadata(b"GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: Mozilla/5.0");
    let decision = rewriter.rewrite_request(&mut metadata);
    assert!(decision.has_ua);
    assert!(!decision.modified);

    let mut metadata = packet_metadata(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n");
    let decision = rewriter.rewrite_request(&mut metadata);
    assert!(!decision.has_ua);
    assert!(!decision.modified);
}

#[test]
fn packet_rewriter_supports_partial_replacement() {
    let cfg = Config {
        server_mode: ServerMode::Nfqueue,
        rewrite_mode: RewriteMode::Global,
        user_agent: "UA$1".to_string(),
        user_agent_regex: "Mozilla/(\\d+)".to_string(),
        user_agent_partial_replace: true,
        ..Config::default()
    };
    let rewriter = new_rewriter(&cfg, None).unwrap();
    let mut metadata =
        packet_metadata(b"GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: Mozilla/5.0\r\n\r\n");

    let decision = rewriter.rewrite_request(&mut metadata);

    assert!(decision.modified);
    assert!(packet_payload(&metadata).contains("User-Agent: UA5.0      \r\n"));
}

#[test]
fn packet_rewriter_partial_replacement_maps_each_invalid_utf8_byte() {
    let cfg = Config {
        server_mode: ServerMode::Nfqueue,
        rewrite_mode: RewriteMode::Global,
        user_agent: "C".to_string(),
        user_agent_regex: "AB".to_string(),
        user_agent_partial_replace: true,
        ..Config::default()
    };
    let rewriter = new_rewriter(&cfg, None).unwrap();
    // Go sees `[]rune(string(e2 82 41 42))` as U+FFFD U+FFFD A B, so replacing
    // AB with C yields U+FFFD U+FFFD C (7 bytes), truncated back to the
    // original 4-byte slot: ef bf bd ef.
    let mut metadata =
        packet_metadata(b"GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: \xe2\x82AB\r\n\r\n");

    let decision = rewriter.rewrite_request(&mut metadata);

    assert!(decision.modified);
    let payload = &metadata.packet.as_ref().unwrap().payload;
    let expected = b"User-Agent: \xef\xbf\xbd\xef";
    assert!(
        payload
            .windows(expected.len())
            .any(|window| window == expected),
        "payload={payload:?}"
    );
}

#[test]
fn packet_rewriter_keeps_raw_bytes_when_partial_regex_does_not_match() {
    let cfg = Config {
        server_mode: ServerMode::Nfqueue,
        rewrite_mode: RewriteMode::Global,
        user_agent: "C".to_string(),
        user_agent_regex: "XYZ".to_string(),
        user_agent_partial_replace: true,
        ..Config::default()
    };
    let rewriter = new_rewriter(&cfg, None).unwrap();
    let original = b"GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: \xe2\x82AB\r\n\r\n";
    let mut metadata = packet_metadata(original);

    let decision = rewriter.rewrite_request(&mut metadata);

    assert!(decision.has_ua);
    assert!(!decision.modified);
    assert_eq!(metadata.packet.as_ref().unwrap().payload, original);
}

#[test]
fn packet_rewriter_matches_the_tag_case_insensitively() {
    let rewriter = packet_rewriter(false);
    let mut metadata =
        packet_metadata(b"GET / HTTP/1.1\r\nHost: example.com\r\nuser-agent: mozilla/5.0\r\n\r\n");

    let decision = rewriter.rewrite_request(&mut metadata);

    assert!(decision.modified);
    assert!(packet_payload(&metadata).contains("user-agent: curl/8.0   \r\n"));
}

#[test]
fn packet_rewriter_respects_direct_mode_and_missing_packets() {
    let direct = Config {
        server_mode: ServerMode::Nfqueue,
        rewrite_mode: RewriteMode::Direct,
        ..Config::default()
    };
    let rewriter = new_rewriter(&direct, None).unwrap();
    let mut metadata =
        packet_metadata(b"GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: Mozilla/5.0\r\n\r\n");
    let decision = rewriter.rewrite_request(&mut metadata);
    assert!(!decision.modified);

    let rewriter = packet_rewriter(false);
    let mut metadata = Metadata::new();
    let decision = rewriter.rewrite_request(&mut metadata);
    assert!(!decision.modified);
}
