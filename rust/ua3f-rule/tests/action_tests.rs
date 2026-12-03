//! Port of the `internal/rule/action` tests plus coverage for the factories.

use http::header::{HeaderValue, ACCEPT_ENCODING, CONTENT_LENGTH, USER_AGENT};
use http::{Method, StatusCode, Uri};
use std::sync::{Arc, Mutex};
use ua3f_core::common::{
    Action, ActionType, ConnLink, ConnWriter, Direction, HttpRequest, HttpResponse, Metadata,
};
use ua3f_core::config::Rule;

use ua3f_rule::action::{
    self, BodyReplaceRegex, Direct, Drop, HeaderAdd, HeaderDelete, HeaderReplace,
    HeaderReplaceRegex, Reject,
};

fn metadata_with_request(host: &str, user_agent: &str) -> Metadata {
    let mut metadata = Metadata::new();
    let mut request =
        HttpRequest::new(Method::GET, Uri::from_static("http://example.com/path?q=1"));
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

fn metadata_with_response() -> Metadata {
    let mut metadata = metadata_with_request("example.com:80", "Mozilla/5.0");
    let mut response = HttpResponse::new(StatusCode::OK);
    response.body = Some(b"hello world".to_vec());
    metadata.update_response(response);
    metadata
}

fn make_rule(action: &str) -> Rule {
    Rule {
        action: action.to_string(),
        ..Rule::default()
    }
}

#[test]
fn direct_does_not_block_and_keeps_user_agent() {
    let mut metadata = metadata_with_request("example.com:80", "Mozilla/5.0");
    let action = Direct::new(None);

    assert_eq!(action.action_type(), ActionType::Direct);
    assert_eq!(action.direction(), Direction::Dual);
    assert!(!action.execute(&mut metadata).unwrap());
    assert_eq!(
        metadata.request.as_ref().unwrap().headers[USER_AGENT],
        "Mozilla/5.0"
    );
}

#[test]
fn direct_without_request_is_a_no_op() {
    let mut metadata = Metadata::new();
    assert!(!Direct::new(None).execute(&mut metadata).unwrap());
    assert!(metadata.request.is_none());
}

#[test]
fn drop_and_reject_log_and_return_false() {
    let mut metadata = metadata_with_request("example.com:80", "Mozilla/5.0");

    let drop = Drop::new(None, Direction::Request);
    assert_eq!(drop.action_type(), ActionType::Drop);
    assert_eq!(drop.direction(), Direction::Request);
    assert!(!drop.execute(&mut metadata).unwrap());

    let reject = Reject::new(None, Direction::Response);
    assert_eq!(reject.action_type(), ActionType::Reject);
    assert_eq!(reject.direction(), Direction::Response);
    assert!(!reject.execute(&mut metadata).unwrap());
}

#[test]
fn header_add_appends_value() {
    let mut metadata = metadata_with_request("example.com:80", "Mozilla/5.0");
    let action = HeaderAdd::new(None, "X-Test", "value", false, Direction::Request);

    assert_eq!(action.action_type(), ActionType::Add);
    assert!(!action.execute(&mut metadata).unwrap());
    let values: Vec<_> = metadata
        .request
        .as_ref()
        .unwrap()
        .headers
        .get_all("X-Test")
        .iter()
        .map(|value| value.to_str().unwrap().to_string())
        .collect();
    assert_eq!(values, vec!["value".to_string()]);
}

#[test]
fn header_delete_removes_all_values_and_honors_continue() {
    let mut metadata = metadata_with_request("example.com:80", "Mozilla/5.0");
    let request = metadata.request.as_mut().unwrap();
    request
        .headers
        .append("X-Test", HeaderValue::from_static("a"));
    request
        .headers
        .append("X-Test", HeaderValue::from_static("b"));

    let action = HeaderDelete::new(None, "X-Test", true, Direction::Request);
    assert!(action.execute(&mut metadata).unwrap());
    assert!(!metadata
        .request
        .as_ref()
        .unwrap()
        .headers
        .contains_key("X-Test"));

    // Deleting an absent header keeps the action's continue flag and does nothing.
    let action = HeaderDelete::new(None, "X-Missing", false, Direction::Request);
    assert!(!action.execute(&mut metadata).unwrap());
}

#[test]
fn header_replace_overwrites_existing_value() {
    let mut metadata = metadata_with_request("example.com:80", "Mozilla/5.0");
    let action = HeaderReplace::new(None, "User-Agent", "curl/8.0", true, Direction::Request);

    assert_eq!(action.action_type(), ActionType::Replace);
    assert!(action.execute(&mut metadata).unwrap());
    assert_eq!(
        metadata.request.as_ref().unwrap().headers[USER_AGENT],
        "curl/8.0"
    );

    // Missing header: Go sets it anyway, then returns the continue flag.
    let action = HeaderReplace::new(None, "X-Missing", "value", false, Direction::Request);
    assert!(!action.execute(&mut metadata).unwrap());
    assert_eq!(
        metadata.request.as_ref().unwrap().headers["X-Missing"],
        "value"
    );
}

#[test]
fn header_replace_regex_is_case_insensitive() {
    let mut metadata = metadata_with_request("example.com:80", "Mozilla/5.0");
    let action = HeaderReplaceRegex::new(
        None,
        "User-Agent",
        r"mozilla/(\d+)\.(\d+)",
        "UA$1",
        false,
        Direction::Request,
    )
    .unwrap();

    assert_eq!(action.action_type(), ActionType::ReplaceRegex);
    assert!(!action.execute(&mut metadata).unwrap());
    assert_eq!(
        metadata.request.as_ref().unwrap().headers[USER_AGENT],
        "UA5"
    );
}

#[test]
fn header_replace_regex_supports_whole_match_placeholder() {
    let mut metadata = metadata_with_request("example.com:80", "Mozilla/5.0");
    let action = HeaderReplaceRegex::new(
        None,
        "User-Agent",
        r"mozilla",
        "[$&]",
        false,
        Direction::Request,
    )
    .unwrap();

    action.execute(&mut metadata).unwrap();
    assert_eq!(
        metadata.request.as_ref().unwrap().headers[USER_AGENT],
        "[Mozilla]/5.0"
    );
}

#[test]
fn header_actions_accept_and_read_non_ascii_values() {
    // Configured (outgoing) values: Go's Header.Set/Add store UTF-8 bytes.
    let mut metadata = metadata_with_request("example.com:80", "Mozilla/5.0");
    let action = HeaderReplace::new(None, "User-Agent", "微信", true, Direction::Request);
    assert!(action.execute(&mut metadata).unwrap());
    assert_eq!(
        metadata
            .request
            .as_ref()
            .unwrap()
            .headers
            .get(USER_AGENT)
            .unwrap()
            .as_bytes(),
        "微信".as_bytes()
    );

    let mut metadata = metadata_with_request("example.com:80", "Mozilla/5.0");
    let action = HeaderAdd::new(None, "X-Test", "淘宝/1.0", false, Direction::Request);
    action.execute(&mut metadata).unwrap();
    assert_eq!(
        metadata
            .request
            .as_ref()
            .unwrap()
            .headers
            .get("X-Test")
            .unwrap()
            .as_bytes(),
        "淘宝/1.0".as_bytes()
    );

    // Incoming values: a Chinese User-Agent is visible to REPLACE (and is
    // logged/recorded) instead of collapsing to "".
    let mut metadata = metadata_with_request("example.com:80", "");
    metadata.request.as_mut().unwrap().headers.insert(
        USER_AGENT,
        HeaderValue::from_bytes("微信/8.0".as_bytes()).unwrap(),
    );
    let action = HeaderReplace::new(None, "User-Agent", "淘宝/1.0", false, Direction::Request);
    action.execute(&mut metadata).unwrap();
    assert_eq!(
        metadata.request.as_ref().unwrap().headers[USER_AGENT].as_bytes(),
        "淘宝/1.0".as_bytes()
    );
}

#[test]
fn header_actions_reject_crlf_in_configured_values() {
    let mut metadata = metadata_with_request("example.com:80", "Mozilla/5.0");
    let action = HeaderReplace::new(
        None,
        "User-Agent",
        "a\r\nInjected: b",
        false,
        Direction::Request,
    );
    assert!(action.execute(&mut metadata).is_err());
    // The header is left untouched.
    assert_eq!(
        metadata.request.as_ref().unwrap().headers[USER_AGENT],
        "Mozilla/5.0"
    );
}

#[test]
fn header_delete_removes_non_ascii_valued_headers() {
    let mut metadata = metadata_with_request("example.com:80", "");
    metadata.request.as_mut().unwrap().headers.insert(
        USER_AGENT,
        HeaderValue::from_bytes("微信".as_bytes()).unwrap(),
    );

    let action = HeaderDelete::new(None, "User-Agent", true, Direction::Request);
    assert!(action.execute(&mut metadata).unwrap());
    assert!(!metadata
        .request
        .as_ref()
        .unwrap()
        .headers
        .contains_key(USER_AGENT));
}

#[test]
fn header_replace_regex_matches_non_ascii_values() {
    let mut metadata = metadata_with_request("example.com:80", "");
    metadata.request.as_mut().unwrap().headers.insert(
        USER_AGENT,
        HeaderValue::from_bytes("微信/8.0.1".as_bytes()).unwrap(),
    );

    let action = HeaderReplaceRegex::new(
        None,
        "User-Agent",
        r"微信/(\d+)",
        "淘宝/$1",
        false,
        Direction::Request,
    )
    .unwrap();
    action.execute(&mut metadata).unwrap();
    assert_eq!(
        metadata.request.as_ref().unwrap().headers[USER_AGENT].as_bytes(),
        "淘宝/8.0.1".as_bytes()
    );
}

#[test]
fn header_replace_regex_preserves_raw_bytes_when_it_does_not_match() {
    let raw = [0xff, 0xfe, b'a', b'b', b'c'];
    let mut metadata = metadata_with_request("example.com:80", "");
    metadata
        .request
        .as_mut()
        .unwrap()
        .headers
        .insert(USER_AGENT, HeaderValue::from_bytes(&raw).unwrap());

    let action =
        HeaderReplaceRegex::new(None, "User-Agent", "ZZZ", "X", false, Direction::Request).unwrap();
    action.execute(&mut metadata).unwrap();
    assert_eq!(
        metadata.request.as_ref().unwrap().headers[USER_AGENT].as_bytes(),
        raw
    );
}

#[test]
fn header_replace_regex_maps_invalid_bytes_when_it_matches() {
    let mut metadata = metadata_with_request("example.com:80", "");
    metadata.request.as_mut().unwrap().headers.insert(
        USER_AGENT,
        HeaderValue::from_bytes(&[0xff, 0xfe, b'a', b'b', b'c']).unwrap(),
    );

    let action =
        HeaderReplaceRegex::new(None, "User-Agent", "abc", "X", false, Direction::Request).unwrap();
    action.execute(&mut metadata).unwrap();
    // Go decodes the whole value with one U+FFFD per invalid byte and rewrites
    // the result: "\u{FFFD}\u{FFFD}X".
    assert_eq!(
        metadata.request.as_ref().unwrap().headers[USER_AGENT].as_bytes(),
        [0xef, 0xbf, 0xbd, 0xef, 0xbf, 0xbd, b'X']
    );
}

#[test]
fn regex_actions_report_the_configured_pattern_in_json() {
    // Go reports `regexp2.Regexp.String()`, the compiler input. Header/body
    // REPLACE-REGEX and redirects must not expose the internal `$` -> `\z`
    // anchor translation; header rules include the `(?i)` prefix Go adds.
    let action = HeaderReplaceRegex::new(
        None,
        "User-Agent",
        "^/old$",
        "new",
        false,
        Direction::Request,
    )
    .unwrap();
    assert_eq!(action.to_json()["regex"], "(?i)^/old$");

    let action = BodyReplaceRegex::new(None, "^/old$", "new", false, Direction::Request).unwrap();
    assert_eq!(action.to_json()["regex"], "^/old$");

    let action = action::Redirect302::new("^/old$", "http://example.com$&").unwrap();
    assert_eq!(action.to_json()["regex"], "^/old$");

    let action = action::Redirect307::new("^/old$", "http://example.com$&").unwrap();
    assert_eq!(action.to_json()["regex"], "^/old$");
}

#[test]
fn header_replace_regex_returns_none_on_invalid_pattern() {
    assert!(
        HeaderReplaceRegex::new(None, "User-Agent", "(", "x", false, Direction::Request).is_none()
    );
}

#[test]
fn header_actions_require_the_matching_message() {
    let mut metadata = Metadata::new();
    let action = HeaderReplace::new(None, "User-Agent", "x", false, Direction::Request);
    let error = action.execute(&mut metadata).unwrap_err();
    assert_eq!(error.to_string(), "request is nil");

    let action = HeaderDelete::new(None, "User-Agent", false, Direction::Response);
    let error = action.execute(&mut metadata).unwrap_err();
    assert_eq!(error.to_string(), "response is nil");
}

#[test]
fn body_replace_regex_rewrites_request_body() {
    let mut metadata = metadata_with_request("example.com:80", "Mozilla/5.0");
    metadata.request.as_mut().unwrap().body = Some(b"hello world".to_vec());
    let action = BodyReplaceRegex::new(None, "world", "rust", false, Direction::Request).unwrap();

    assert_eq!(action.action_type(), ActionType::ReplaceRegex);
    assert!(!action.execute(&mut metadata).unwrap());

    let request = metadata.request.as_ref().unwrap();
    assert_eq!(request.body.as_deref(), Some(b"hello rust".as_slice()));
    assert_eq!(request.headers[CONTENT_LENGTH], "10");
}

#[test]
fn body_replace_regex_rewrites_response_body() {
    let mut metadata = metadata_with_response();
    let action =
        BodyReplaceRegex::new(None, "hello", "goodbye", true, Direction::Response).unwrap();

    assert!(action.execute(&mut metadata).unwrap());
    assert_eq!(
        metadata.response.as_ref().unwrap().body.as_deref(),
        Some(b"goodbye world".as_slice())
    );
}

#[test]
fn body_replace_regex_missing_body_is_empty_string() {
    let mut metadata = metadata_with_request("example.com:80", "Mozilla/5.0");
    // The body is nil: Go treats it as the empty string.
    let action = BodyReplaceRegex::new(None, "x*", "y", false, Direction::Request).unwrap();
    action.execute(&mut metadata).unwrap();
    assert_eq!(
        metadata.request.as_ref().unwrap().body.as_deref(),
        Some(b"y".as_slice())
    );
}

#[test]
fn body_replace_regex_preserves_non_utf8_bytes_when_it_does_not_match() {
    let raw = [0xff, 0xfe, b'a', b'b', b'c'];
    let mut metadata = metadata_with_request("example.com:80", "Mozilla/5.0");
    metadata.request.as_mut().unwrap().body = Some(raw.to_vec());

    let action = BodyReplaceRegex::new(None, "ZZZ", "X", false, Direction::Request).unwrap();
    action.execute(&mut metadata).unwrap();

    assert_eq!(
        metadata.request.as_ref().unwrap().body.as_deref(),
        Some(raw.as_slice())
    );
}

#[test]
fn body_replace_regex_maps_invalid_bytes_only_when_it_matches() {
    let mut metadata = metadata_with_request("example.com:80", "Mozilla/5.0");
    metadata.request.as_mut().unwrap().body = Some(vec![0xff, 0xfe, b'a', b'b', b'c']);

    let action = BodyReplaceRegex::new(None, "abc", "X", false, Direction::Request).unwrap();
    action.execute(&mut metadata).unwrap();

    // Go converts the whole body with one U+FFFD per invalid byte, then applies
    // the replacement: "\u{FFFD}\u{FFFD}X".
    assert_eq!(
        metadata.request.as_ref().unwrap().body.as_deref(),
        Some([0xef, 0xbf, 0xbd, 0xef, 0xbf, 0xbd, b'X'].as_slice())
    );
}

#[test]
fn body_replace_regex_requires_the_matching_message() {
    let mut metadata = Metadata::new();
    let action = BodyReplaceRegex::new(None, "x", "y", false, Direction::Request).unwrap();
    let error = action.execute(&mut metadata).unwrap_err();
    assert_eq!(error.to_string(), "request is nil");

    let action = BodyReplaceRegex::new(None, "x", "y", false, Direction::Response).unwrap();
    let error = action.execute(&mut metadata).unwrap_err();
    assert_eq!(error.to_string(), "response is nil");
}

#[test]
fn new_header_action_covers_the_header_actions() {
    let recorder = None;

    let mut rule = make_rule("ADD");
    rule.rewrite_header = "X-Test".to_string();
    rule.rewrite_value = "value".to_string();
    assert!(action::new_header_action(&rule, recorder.clone()).is_some());

    let mut rule = make_rule("REPLACE-REGEX");
    rule.rewrite_header = "User-Agent".to_string();
    rule.rewrite_regex = "Mozilla".to_string();
    rule.rewrite_value = "curl".to_string();
    assert!(action::new_header_action(&rule, recorder.clone()).is_some());

    let mut rule = make_rule("REPLACE-REGEX");
    rule.rewrite_header = "User-Agent".to_string();
    rule.rewrite_regex = "(".to_string();
    assert!(action::new_header_action(&rule, recorder.clone()).is_none());

    assert!(action::new_header_action(&rule_with("DIRECT"), recorder.clone()).is_some());
    assert!(action::new_header_action(&rule_with("REDIRECT-302"), recorder.clone()).is_none());
    assert!(action::new_header_action(&rule_with("UNKNOWN"), recorder.clone()).is_none());
}

#[test]
fn new_header_action_reject_and_drop_need_an_explicit_direction() {
    assert!(action::new_header_action(&make_rule("REJECT"), None).is_none());
    assert!(action::new_header_action(&make_rule("DROP"), None).is_none());

    let mut rule = make_rule("REJECT");
    rule.rewrite_direction = "REQUEST".to_string();
    assert!(action::new_header_action(&rule, None).is_some());

    let mut rule = make_rule("DROP");
    rule.rewrite_direction = "RESPONSE".to_string();
    assert!(action::new_header_action(&rule, None).is_some());

    let mut rule = make_rule("REJECT");
    rule.rewrite_direction = "DUAL".to_string();
    assert!(action::new_header_action(&rule, None).is_none());
}

#[test]
fn new_body_action_covers_the_body_actions() {
    let mut rule = make_rule("REPLACE-REGEX");
    rule.rewrite_regex = "hello".to_string();
    rule.rewrite_value = "bye".to_string();
    assert!(action::new_body_action(&rule, None).is_some());

    assert!(action::new_body_action(&rule_with("ADD"), None).is_none());
    assert!(action::new_body_action(&rule_with("DIRECT"), None).is_some());
}

#[test]
fn new_url_action_builds_direct_and_redirect_actions() {
    assert!(action::new_url_action(&rule_with("DIRECT"), None).is_some());
    assert!(action::new_url_action(&rule_with("REDIRECT-302"), None).is_some());
    assert!(action::new_url_action(&rule_with("REDIRECT-307"), None).is_some());
    assert!(action::new_url_action(&rule_with("REDIRECT-HEADER"), None).is_some());
    assert!(action::new_url_action(&rule_with("ADD"), None).is_none());
}

fn rule_with(action: &str) -> Rule {
    make_rule(action)
}

#[test]
fn delete_action_removes_empty_valued_headers() {
    let action = ua3f_rule::action::HeaderDelete::new(
        None,
        "X-Empty".to_string(),
        true,
        ua3f_core::common::Direction::Request,
    );
    let mut metadata = ua3f_core::common::Metadata::new();
    let mut request =
        ua3f_core::common::HttpRequest::new(http::Method::GET, http::Uri::from_static("/"));
    request
        .headers
        .insert("x-empty", http::HeaderValue::from_static(""));
    metadata.request = Some(request);
    let result = action.execute(&mut metadata).expect("delete empty header");
    assert!(result, "continue flag preserved");
    assert!(
        metadata
            .request
            .as_ref()
            .expect("request")
            .headers
            .get("x-empty")
            .is_none(),
        "empty-valued header must be removed"
    );
}

#[test]
fn redirect_header_cross_host_fetches_and_relays_response() {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};
    use ua3f_core::common::{ConnLink, ConnWriter};

    #[derive(Clone)]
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
        let mut buf = [0u8; 1024];
        while !request.windows(4).any(|window| window == b"\r\n\r\n") {
            let read = stream.read(&mut buf).expect("read request");
            if read == 0 {
                break;
            }
            request.extend_from_slice(&buf[..read]);
        }
        let request = String::from_utf8_lossy(&request).to_string();
        assert!(
            request.starts_with("GET /path?q=1 HTTP/1.1\r\n"),
            "{request}"
        );
        let lower = request.to_ascii_lowercase();
        assert!(lower.contains("\r\nhost: 127.0.0.1:"), "{request}");
        stream
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 10\r\n\r\nredirected",
            )
            .expect("write response");
    });

    let mut metadata = metadata_with_request("example.com", "");
    let mut link = ConnLink::new();
    let output = Arc::new(Mutex::new(Vec::new()));
    link.l_writer = Some(Arc::new(Capture(output.clone())));
    metadata.conn_link = Some(Arc::new(link));

    let action =
        action::RedirectHeader::new(r"^http://example\.com", format!("http://127.0.0.1:{port}"))
            .expect("action");
    let contine = action.execute(&mut metadata).expect("execute");
    assert!(!contine, "cross-host redirect stops the pipeline");

    server.join().expect("server");
    let relayed = output.lock().unwrap().clone();
    let relayed = String::from_utf8_lossy(&relayed).to_string();
    assert!(relayed.starts_with("HTTP/1.1 200 OK\r\n"), "{relayed}");
    assert!(relayed.contains("Connection: close\r\n"), "{relayed}");
    assert!(relayed.contains("Content-Length: 10\r\n"), "{relayed}");
    assert!(relayed.ends_with("\r\n\r\nredirected"), "{relayed}");
}

#[test]
fn redirect_header_cross_host_decodes_gzip_without_framing() {
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};
    use ua3f_core::common::{ConnLink, ConnWriter};

    #[derive(Clone)]
    struct Capture(Arc<Mutex<Vec<u8>>>);
    impl ConnWriter for Capture {
        fn write(&self, bytes: &[u8]) -> std::io::Result<()> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(())
        }
    }

    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(b"hello gzip").expect("gzip");
    let compressed = encoder.finish().expect("gzip finish");

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        let mut request = Vec::new();
        let mut buf = [0u8; 1024];
        while !request.windows(4).any(|window| window == b"\r\n\r\n") {
            let read = stream.read(&mut buf).expect("read request");
            if read == 0 {
                break;
            }
            request.extend_from_slice(&buf[..read]);
        }
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n",
            compressed.len()
        );
        stream.write_all(response.as_bytes()).expect("headers");
        stream.write_all(&compressed).expect("body");
    });

    let mut metadata = metadata_with_request("example.com", "");
    let mut link = ConnLink::new();
    let output = Arc::new(Mutex::new(Vec::new()));
    link.l_writer = Some(Arc::new(Capture(output.clone())));
    metadata.conn_link = Some(Arc::new(link));

    let action =
        action::RedirectHeader::new(r"^http://example\.com", format!("http://127.0.0.1:{port}"))
            .expect("action");
    assert!(!action.execute(&mut metadata).expect("execute"));
    server.join().expect("server");

    let relayed = output.lock().unwrap().clone();
    let relayed = String::from_utf8_lossy(&relayed).to_string();
    assert!(!relayed.contains("Content-Encoding"), "{relayed}");
    assert!(!relayed.contains("Content-Length"), "{relayed}");
    assert!(!relayed.contains("Transfer-Encoding"), "{relayed}");
    assert!(relayed.ends_with("\r\n\r\nhello gzip"), "{relayed}");
}

// ---------------------------------------------------------------------------
// Cross-host REDIRECT-HEADER request/response parity (E1/E2)
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct CaptureWriter(Arc<Mutex<Vec<u8>>>);

impl ConnWriter for CaptureWriter {
    fn write(&self, bytes: &[u8]) -> std::io::Result<()> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(())
    }
}

fn capture_link(output: Arc<Mutex<Vec<u8>>>) -> ConnLink {
    let mut link = ConnLink::new();
    link.l_writer = Some(Arc::new(CaptureWriter(output)));
    link
}

fn read_request_head(stream: &mut std::net::TcpStream) -> String {
    use std::io::Read;
    let mut request = Vec::new();
    let mut buffer = [0u8; 1024];
    while !request.windows(4).any(|window| window == b"\r\n\r\n") {
        let read = stream.read(&mut buffer).expect("read request");
        if read == 0 {
            break;
        }
        request.extend_from_slice(&buffer[..read]);
    }
    String::from_utf8_lossy(&request).to_string()
}

fn split_response(bytes: &[u8]) -> (String, Vec<u8>) {
    let end = bytes
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .expect("response head");
    (
        String::from_utf8_lossy(&bytes[..end + 2]).to_string(),
        bytes[end + 4..].to_vec(),
    )
}

fn decode_chunked_body(mut body: &[u8]) -> Vec<u8> {
    let mut decoded = Vec::new();
    loop {
        let line_end = body
            .windows(2)
            .position(|window| window == b"\r\n")
            .expect("chunk size line");
        let size = usize::from_str_radix(
            std::str::from_utf8(&body[..line_end]).expect("chunk size"),
            16,
        )
        .expect("chunk size");
        body = &body[line_end + 2..];
        if size == 0 {
            break;
        }
        decoded.extend_from_slice(&body[..size]);
        body = &body[size + 2..];
    }
    decoded
}

#[test]
fn redirect_header_forwards_explicit_accept_encoding_gzip_untouched() {
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use std::io::Write;
    use std::net::TcpListener;

    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(b"compressed response").expect("gzip");
    let compressed = encoder.finish().expect("gzip finish");

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    let expected = compressed.clone();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        let request = read_request_head(&mut stream);
        let lower = request.to_ascii_lowercase();
        assert!(
            lower.contains("\r\naccept-encoding: gzip\r\n"),
            "caller Accept-Encoding must be forwarded: {request}"
        );
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n",
            expected.len()
        );
        stream.write_all(response.as_bytes()).expect("headers");
        stream.write_all(&expected).expect("body");
    });

    let mut metadata = metadata_with_request("example.com", "");
    metadata
        .request
        .as_mut()
        .unwrap()
        .headers
        .insert(ACCEPT_ENCODING, HeaderValue::from_static("gzip"));
    let output = Arc::new(Mutex::new(Vec::new()));
    metadata.conn_link = Some(Arc::new(capture_link(output.clone())));

    let action =
        action::RedirectHeader::new(r"^http://example\.com", format!("http://127.0.0.1:{port}"))
            .expect("action");
    assert!(!action.execute(&mut metadata).expect("execute"));
    server.join().expect("server");

    let relayed = output.lock().unwrap().clone();
    let (head, body) = split_response(&relayed);
    assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{head}");
    assert!(head.contains("Content-Encoding: gzip\r\n"), "{head}");
    assert!(
        head.contains(&format!("Content-Length: {}\r\n", compressed.len())),
        "{head}"
    );
    assert_eq!(
        body, compressed,
        "compressed bytes must be relayed untouched"
    );
}

#[test]
fn redirect_header_streams_the_response_body() {
    use std::io::Write;
    use std::net::TcpListener;
    use std::sync::mpsc;

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    let (head_tx, head_rx) = mpsc::channel();
    #[derive(Clone)]
    struct SignalingWriter {
        output: Arc<Mutex<Vec<u8>>>,
        signal: Arc<Mutex<Option<mpsc::Sender<()>>>>,
    }
    impl ConnWriter for SignalingWriter {
        fn write(&self, bytes: &[u8]) -> std::io::Result<()> {
            self.output.lock().unwrap().extend_from_slice(bytes);
            if let Some(signal) = self.signal.lock().unwrap().take() {
                let _ = signal.send(());
            }
            Ok(())
        }
    }

    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        let _ = read_request_head(&mut stream);
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\n")
            .expect("headers");
        // The relayed head must reach the client before the body is complete.
        head_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("response head should be relayed before the body");
        stream.write_all(b"hello").expect("body");
    });

    let mut metadata = metadata_with_request("example.com", "");
    let output = Arc::new(Mutex::new(Vec::new()));
    let mut link = ConnLink::new();
    link.l_writer = Some(Arc::new(SignalingWriter {
        output: output.clone(),
        signal: Arc::new(Mutex::new(Some(head_tx))),
    }));
    metadata.conn_link = Some(Arc::new(link));

    let action =
        action::RedirectHeader::new(r"^http://example\.com", format!("http://127.0.0.1:{port}"))
            .expect("action");
    assert!(!action.execute(&mut metadata).expect("execute"));
    server.join().expect("server");

    let relayed = output.lock().unwrap().clone();
    let (head, body) = split_response(&relayed);
    assert!(head.contains("Content-Length: 5\r\n"), "{head}");
    assert_eq!(body, b"hello");
}

#[test]
fn redirect_header_streams_chunked_responses_as_chunked() {
    use std::io::Write;
    use std::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        let _ = read_request_head(&mut stream);
        stream
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n",
            )
            .expect("headers");
        stream.write_all(b"5\r\nhello\r\n").expect("chunk");
        stream.write_all(b"6\r\n world\r\n").expect("chunk");
        stream.write_all(b"0\r\n\r\n").expect("final chunk");
    });

    let mut metadata = metadata_with_request("example.com", "");
    let output = Arc::new(Mutex::new(Vec::new()));
    metadata.conn_link = Some(Arc::new(capture_link(output.clone())));

    let action =
        action::RedirectHeader::new(r"^http://example\.com", format!("http://127.0.0.1:{port}"))
            .expect("action");
    assert!(!action.execute(&mut metadata).expect("execute"));
    server.join().expect("server");

    let relayed = output.lock().unwrap().clone();
    let (head, body) = split_response(&relayed);
    assert!(head.contains("Transfer-Encoding: chunked\r\n"), "{head}");
    assert_eq!(decode_chunked_body(&body), b"hello world");
    assert!(body.ends_with(b"0\r\n\r\n"), "{body:?}");
}

#[test]
fn redirect_header_preserves_chunked_requests() {
    use std::io::{Read, Write};
    use std::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        // Read the head byte-by-byte so no chunked body bytes are consumed.
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.windows(4).any(|window| window == b"\r\n\r\n") {
            match stream.read(&mut byte) {
                Ok(0) | Err(_) => break,
                Ok(_) => head.push(byte[0]),
            }
        }
        let request = String::from_utf8_lossy(&head).to_string();
        let lower = request.to_ascii_lowercase();
        assert!(
            lower.contains("\r\ntransfer-encoding: chunked\r\n"),
            "chunked request must stay chunked: {request}"
        );
        let mut body = Vec::new();
        let mut buffer = [0u8; 1024];
        while !body.windows(5).any(|window| window == b"0\r\n\r\n") {
            match stream.read(&mut buffer) {
                Ok(0) | Err(_) => break,
                Ok(read) => body.extend_from_slice(&buffer[..read]),
            }
        }
        let body = String::from_utf8_lossy(&body).to_string();
        assert!(body.contains("hello"), "{body}");
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .expect("response");
    });

    let mut metadata = metadata_with_request("example.com", "");
    let request = metadata.request.as_mut().unwrap();
    request.chunked = true;
    request.body = Some(b"hello".to_vec());
    let output = Arc::new(Mutex::new(Vec::new()));
    metadata.conn_link = Some(Arc::new(capture_link(output)));

    let action =
        action::RedirectHeader::new(r"^http://example\.com", format!("http://127.0.0.1:{port}"))
            .expect("action");
    assert!(!action.execute(&mut metadata).expect("execute"));
    server.join().expect("server");
}

#[test]
fn redirect_header_preserves_explicit_content_length_zero() {
    use std::io::Write;
    use std::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        let request = read_request_head(&mut stream);
        let lower = request.to_ascii_lowercase();
        assert!(
            lower.contains("\r\ncontent-length: 0\r\n"),
            "explicit Content-Length: 0 must be preserved: {request}"
        );
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .expect("response");
    });

    let mut metadata = metadata_with_request("example.com", "");
    metadata
        .request
        .as_mut()
        .unwrap()
        .headers
        .insert(CONTENT_LENGTH, HeaderValue::from_static("0"));
    let output = Arc::new(Mutex::new(Vec::new()));
    metadata.conn_link = Some(Arc::new(capture_link(output)));

    let action =
        action::RedirectHeader::new(r"^http://example\.com", format!("http://127.0.0.1:{port}"))
            .expect("action");
    assert!(!action.execute(&mut metadata).expect("execute"));
    server.join().expect("server");
}

#[test]
fn redirect_header_defaults_to_go_user_agent() {
    use std::io::Write;
    use std::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        let request = read_request_head(&mut stream);
        let lower = request.to_ascii_lowercase();
        assert!(
            lower.contains("\r\nuser-agent: go-http-client/1.1\r\n"),
            "Go's transport default User-Agent is required: {request}"
        );
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .expect("response");
    });

    let mut metadata = metadata_with_request("example.com", "");
    let output = Arc::new(Mutex::new(Vec::new()));
    metadata.conn_link = Some(Arc::new(capture_link(output)));

    let action =
        action::RedirectHeader::new(r"^http://example\.com", format!("http://127.0.0.1:{port}"))
            .expect("action");
    assert!(!action.execute(&mut metadata).expect("execute"));
    server.join().expect("server");
}

#[test]
fn redirect_header_accepts_unicode_idn_same_host_targets() {
    let mut metadata = metadata_with_request("bücher.example", "");
    let action =
        action::RedirectHeader::new(r"^http://bücher\.example", "http://bücher.example/new")
            .expect("action");
    assert!(action.execute(&mut metadata).expect("execute"));
    assert_eq!(
        metadata.request.as_ref().unwrap().uri.path(),
        "/new/path",
        "the Unicode host must match the intercepted Host header"
    );
}

#[test]
fn redirect_header_same_host_ignores_userinfo() {
    let mut metadata = metadata_with_request("example.com", "");
    let action =
        action::RedirectHeader::new(r"^http://example\.com", "http://user:pass@example.com/new")
            .expect("action");
    assert!(
        action.execute(&mut metadata).expect("execute"),
        "Go compares Request.Host with u.Host, which excludes userinfo"
    );
    assert_eq!(metadata.request.as_ref().unwrap().uri.path(), "/new/path");
}

#[test]
fn redirect_header_same_host_preserves_explicit_default_ports() {
    for (scheme, port) in [("http", 80), ("https", 443)] {
        let host = format!("example.com:{port}");
        let mut metadata = metadata_with_request(&host, "");
        if scheme == "https" {
            metadata.request.as_mut().unwrap().tls = true;
        }
        let url = format!("{scheme}://example.com:{port}/new");
        let action = action::RedirectHeader::new(&format!(r"^{scheme}://example\.com:{port}"), url)
            .expect("action");
        assert!(
            action.execute(&mut metadata).expect("execute"),
            "explicit :{port} is part of Go's u.Host and must match the request"
        );
        assert_eq!(metadata.request.as_ref().unwrap().uri.path(), "/new/path");
    }
}

#[test]
fn redirect_header_cross_host_host_header_excludes_userinfo() {
    use std::io::Write;
    use std::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        let request = read_request_head(&mut stream);
        let lower = request.to_ascii_lowercase();
        assert!(
            request.starts_with("GET /secret/path?q=1 HTTP/1.1\r\n"),
            "{request}"
        );
        assert!(
            lower.contains(&format!("\r\nhost: 127.0.0.1:{port}\r\n")),
            "outgoing Host must be the authority without userinfo: {request}"
        );
        assert!(!lower.contains("user:pass"), "{request}");
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .expect("response");
    });

    let mut metadata = metadata_with_request("example.com", "");
    let output = Arc::new(Mutex::new(Vec::new()));
    metadata.conn_link = Some(Arc::new(capture_link(output)));

    let action = action::RedirectHeader::new(
        r"^http://example\.com",
        format!("http://user:pass@127.0.0.1:{port}/secret"),
    )
    .expect("action");
    assert!(!action.execute(&mut metadata).expect("execute"));
    server.join().expect("server");
}

#[test]
fn redirect_header_cross_host_adds_userinfo_basic_auth() {
    use std::io::Write;
    use std::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        let request = read_request_head(&mut stream);
        let lower = request.to_ascii_lowercase();
        assert!(
            lower.contains("\r\nauthorization: basic dxnlcjpwyxnz\r\n"),
            "URL userinfo must become Basic auth like Go's client: {request}"
        );
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .expect("response");
    });

    let mut metadata = metadata_with_request("example.com", "");
    let output = Arc::new(Mutex::new(Vec::new()));
    metadata.conn_link = Some(Arc::new(capture_link(output)));

    let action = action::RedirectHeader::new(
        r"^http://example\.com",
        format!("http://user:pass@127.0.0.1:{port}/secret"),
    )
    .expect("action");
    assert!(!action.execute(&mut metadata).expect("execute"));
    server.join().expect("server");
}

#[test]
fn redirect_header_cross_host_decodes_percent_encoded_basic_auth() {
    use std::io::Write;
    use std::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        let request = read_request_head(&mut stream);
        let lower = request.to_ascii_lowercase();
        // Go's URL.User returns the decoded "user:pass".
        assert!(
            lower.contains("\r\nauthorization: basic dxnlcjpwyxnz\r\n"),
            "percent-encoded userinfo must be decoded before base64: {request}"
        );
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .expect("response");
    });

    let mut metadata = metadata_with_request("example.com", "");
    let output = Arc::new(Mutex::new(Vec::new()));
    metadata.conn_link = Some(Arc::new(capture_link(output)));

    let action = action::RedirectHeader::new(
        r"^http://example\.com",
        format!("http://%75ser:%70ass@127.0.0.1:{port}/secret"),
    )
    .expect("action");
    assert!(!action.execute(&mut metadata).expect("execute"));
    server.join().expect("server");
}

#[test]
fn redirect_header_cross_host_sends_empty_userinfo_basic_auth() {
    use std::io::Write;
    use std::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        let request = read_request_head(&mut stream);
        let lower = request.to_ascii_lowercase();
        // Go keeps `URL.User` non-nil for `http://@host/` and sends Basic ":".
        assert!(
            lower.contains("\r\nauthorization: basic og==\r\n"),
            "empty userinfo must still produce empty Basic auth: {request}"
        );
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .expect("response");
    });

    let mut metadata = metadata_with_request("example.com", "");
    let output = Arc::new(Mutex::new(Vec::new()));
    metadata.conn_link = Some(Arc::new(capture_link(output)));

    let action = action::RedirectHeader::new(
        r"^http://example\.com",
        format!("http://@127.0.0.1:{port}/secret"),
    )
    .expect("action");
    assert!(!action.execute(&mut metadata).expect("execute"));
    server.join().expect("server");
}

#[test]
fn redirect_header_cross_host_keeps_existing_authorization() {
    use std::io::Write;
    use std::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        let request = read_request_head(&mut stream);
        let lower = request.to_ascii_lowercase();
        assert!(
            lower.contains("\r\nauthorization: bearer existing\r\n"),
            "an existing Authorization must win over URL userinfo: {request}"
        );
        assert!(!lower.contains("basic dxnlcjpwyxnz"), "{request}");
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .expect("response");
    });

    let mut metadata = metadata_with_request("example.com", "");
    metadata.request.as_mut().unwrap().headers.insert(
        http::header::AUTHORIZATION,
        HeaderValue::from_static("Bearer existing"),
    );
    let output = Arc::new(Mutex::new(Vec::new()));
    metadata.conn_link = Some(Arc::new(capture_link(output)));

    let action = action::RedirectHeader::new(
        r"^http://example\.com",
        format!("http://user:pass@127.0.0.1:{port}/secret"),
    )
    .expect("action");
    assert!(!action.execute(&mut metadata).expect("execute"));
    server.join().expect("server");
}

#[test]
fn redirect_header_treats_client_write_failure_as_terminal() {
    use std::io::Write;
    use std::net::TcpListener;

    struct FailingWriter;
    impl ConnWriter for FailingWriter {
        fn write(&self, _bytes: &[u8]) -> std::io::Result<()> {
            Err(std::io::Error::new(
                std::io::ErrorKind::WouldBlock,
                "connection writer is full",
            ))
        }
    }

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        let _ = read_request_head(&mut stream);
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .expect("response");
    });

    let mut metadata = metadata_with_request("example.com", "");
    let mut link = ConnLink::new();
    link.l_writer = Some(Arc::new(FailingWriter));
    metadata.conn_link = Some(Arc::new(link));

    let action =
        action::RedirectHeader::new(r"^http://example\.com", format!("http://127.0.0.1:{port}"))
            .expect("action");
    // A terminal redirect must stay terminal even when the response write
    // fails, so the server cannot append the origin's response to the partial
    // redirect response.
    assert!(!action.execute(&mut metadata).expect("execute"));
    server.join().expect("server");
}

#[test]
fn redirect_302_full_writer_stays_terminal() {
    struct FailingWriter;
    impl ConnWriter for FailingWriter {
        fn write(&self, _bytes: &[u8]) -> std::io::Result<()> {
            Err(std::io::Error::new(
                std::io::ErrorKind::WouldBlock,
                "connection writer is full",
            ))
        }
    }

    let mut metadata = metadata_with_request("example.com", "");
    let mut link = ConnLink::new();
    link.l_writer = Some(Arc::new(FailingWriter));
    metadata.conn_link = Some(Arc::new(link));

    let action = action::Redirect302::new(r"^http://example\.com", "http://other.example/new")
        .expect("action");
    // Ok(false) sets `decision.redirect`; an Err would make base forward the
    // request to the origin after the redirect decision.
    assert!(!action.execute(&mut metadata).expect("execute"));
}

#[test]
fn redirect_307_full_writer_stays_terminal() {
    struct FailingWriter;
    impl ConnWriter for FailingWriter {
        fn write(&self, _bytes: &[u8]) -> std::io::Result<()> {
            Err(std::io::Error::new(
                std::io::ErrorKind::WouldBlock,
                "connection writer is full",
            ))
        }
    }

    let mut metadata = metadata_with_request("example.com", "");
    let mut link = ConnLink::new();
    link.l_writer = Some(Arc::new(FailingWriter));
    metadata.conn_link = Some(Arc::new(link));

    let action = action::Redirect307::new(r"^http://example\.com", "http://other.example/new")
        .expect("action");
    assert!(!action.execute(&mut metadata).expect("execute"));
}

// ---------------------------------------------------------------------------
// Auto-gzip predicate parity (R6): HEAD, Range and empty Accept-Encoding
// ---------------------------------------------------------------------------

#[test]
fn redirect_header_does_not_add_gzip_for_head() {
    use std::io::Write;
    use std::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        let request = read_request_head(&mut stream);
        let lower = request.to_ascii_lowercase();
        assert!(
            !lower.contains("\r\naccept-encoding:"),
            "Go does not add gzip to HEAD requests: {request}"
        );
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 5\r\n\r\n")
            .expect("response");
    });

    let mut metadata = metadata_with_request("example.com", "");
    metadata.request.as_mut().unwrap().method = Method::HEAD;
    let output = Arc::new(Mutex::new(Vec::new()));
    metadata.conn_link = Some(Arc::new(capture_link(output.clone())));

    let action =
        action::RedirectHeader::new(r"^http://example\.com", format!("http://127.0.0.1:{port}"))
            .expect("action");
    assert!(!action.execute(&mut metadata).expect("execute"));
    server.join().expect("server");

    let relayed = output.lock().unwrap().clone();
    let (head, body) = split_response(&relayed);
    assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{head}");
    assert!(head.contains("Content-Encoding: gzip\r\n"), "{head}");
    assert!(head.contains("Content-Length: 5\r\n"), "{head}");
    assert!(body.is_empty(), "HEAD must not relay a body: {body:?}");
}

#[test]
fn redirect_header_leaves_range_206_encoded_and_untouched() {
    use std::io::Write;
    use std::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    // A partial gzip stream: decoding it would fail mid-stream.
    let partial = b"\x1f\x8b\x08\x00\x00";
    let expected = partial.to_vec();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        let request = read_request_head(&mut stream);
        let lower = request.to_ascii_lowercase();
        assert!(
            !lower.contains("accept-encoding: gzip"),
            "Go does not add gzip to Range requests: {request}"
        );
        assert!(lower.contains("\r\nrange: bytes=0-4\r\n"), "{request}");
        let response = format!(
            "HTTP/1.1 206 Partial Content\r\nContent-Encoding: gzip\r\nContent-Range: bytes 0-4/10\r\nContent-Length: {}\r\n\r\n",
            expected.len()
        );
        stream.write_all(response.as_bytes()).expect("headers");
        stream.write_all(&expected).expect("body");
    });

    let mut metadata = metadata_with_request("example.com", "");
    {
        let request = metadata.request.as_mut().unwrap();
        request
            .headers
            .insert(http::header::RANGE, HeaderValue::from_static("bytes=0-4"));
        // An empty Accept-Encoding counts as absent in Go, but the Range
        // header still suppresses the automatic gzip.
        request
            .headers
            .insert(ACCEPT_ENCODING, HeaderValue::from_static(""));
    }
    let output = Arc::new(Mutex::new(Vec::new()));
    metadata.conn_link = Some(Arc::new(capture_link(output.clone())));

    let action =
        action::RedirectHeader::new(r"^http://example\.com", format!("http://127.0.0.1:{port}"))
            .expect("action");
    assert!(!action.execute(&mut metadata).expect("execute"));
    server.join().expect("server");

    let relayed = output.lock().unwrap().clone();
    let (head, body) = split_response(&relayed);
    assert!(
        head.starts_with("HTTP/1.1 206 Partial Content\r\n"),
        "{head}"
    );
    assert!(head.contains("Content-Encoding: gzip\r\n"), "{head}");
    assert!(
        head.contains(&format!("Content-Length: {}\r\n", partial.len())),
        "{head}"
    );
    assert_eq!(body, partial, "206 body must stay encoded and untouched");
}

#[test]
fn redirect_header_empty_accept_encoding_gets_gzip_and_decodes() {
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use std::io::Write;
    use std::net::TcpListener;

    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(b"empty ae").expect("gzip");
    let compressed = encoder.finish().expect("gzip finish");
    let expected = compressed.clone();

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        let request = read_request_head(&mut stream);
        let lower = request.to_ascii_lowercase();
        assert!(
            lower.contains("\r\naccept-encoding: gzip\r\n"),
            "an empty Accept-Encoding is replaced with gzip like Go: {request}"
        );
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n",
            expected.len()
        );
        stream.write_all(response.as_bytes()).expect("headers");
        stream.write_all(&expected).expect("body");
    });

    let mut metadata = metadata_with_request("example.com", "");
    metadata
        .request
        .as_mut()
        .unwrap()
        .headers
        .insert(ACCEPT_ENCODING, HeaderValue::from_static(""));
    let output = Arc::new(Mutex::new(Vec::new()));
    metadata.conn_link = Some(Arc::new(capture_link(output.clone())));

    let action =
        action::RedirectHeader::new(r"^http://example\.com", format!("http://127.0.0.1:{port}"))
            .expect("action");
    assert!(!action.execute(&mut metadata).expect("execute"));
    server.join().expect("server");

    let relayed = output.lock().unwrap().clone();
    let (head, body) = split_response(&relayed);
    assert!(!head.contains("Content-Encoding"), "{head}");
    assert!(!head.contains("Content-Length"), "{head}");
    assert_eq!(body, b"empty ae");
}

#[test]
fn redirect_header_relays_combined_content_encoding_untouched() {
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use std::io::Write;
    use std::net::TcpListener;

    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(b"gzip, br payload").expect("gzip");
    let compressed = encoder.finish().expect("gzip finish");
    let expected = compressed.clone();
    let expected_len = expected.len();

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        let _ = read_request_head(&mut stream);
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Encoding: gzip, br\r\nContent-Type: text/plain\r\nContent-Length: {expected_len}\r\n\r\n",
        );
        stream.write_all(response.as_bytes()).expect("headers");
        stream.write_all(&compressed).expect("body");
    });

    let mut metadata = metadata_with_request("example.com", "");
    let output = Arc::new(Mutex::new(Vec::new()));
    metadata.conn_link = Some(Arc::new(capture_link(output.clone())));

    let action =
        action::RedirectHeader::new(r"^http://example\.com", format!("http://127.0.0.1:{port}"))
            .expect("action");
    assert!(!action.execute(&mut metadata).expect("execute"));
    server.join().expect("server");

    let relayed = output.lock().unwrap().clone();
    let (head, body) = split_response(&relayed);
    // Go compares the first Content-Encoding value exactly with "gzip", so a
    // combined value must pass through untouched (no comma-token match).
    assert!(head.contains("Content-Encoding: gzip, br\r\n"), "{head}");
    assert!(
        head.contains(&format!("Content-Length: {expected_len}\r\n")),
        "{head}"
    );
    assert_eq!(body, expected, "combined encoding body must stay encoded");
}

// ---------------------------------------------------------------------------
// Tokio integration: blocking cross-host redirects (R2)
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn concurrent_redirects_do_not_starve_the_timer() {
    use std::io::Write;
    use std::net::TcpListener;
    use std::sync::mpsc;

    let mut signal_senders = Vec::new();
    let mut ports = Vec::new();
    for _ in 0..2 {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().unwrap().port();
        let (signal_tx, signal_rx) = mpsc::channel();
        signal_senders.push(signal_tx);
        ports.push(port);
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let _ = read_request_head(&mut stream);
            // Only the timer task can unblock these: if the runtime workers
            // are parked in the blocking redirect client, it never runs.
            signal_rx
                .recv_timeout(std::time::Duration::from_secs(10))
                .expect("timer signal");
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .expect("response");
        });
    }

    let timer = {
        let signal_senders = signal_senders.clone();
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            for sender in &signal_senders {
                let _ = sender.send(());
            }
        })
    };

    let mut redirects = Vec::new();
    for port in ports {
        redirects.push(tokio::spawn(async move {
            let mut metadata = metadata_with_request("example.com", "");
            let output = Arc::new(Mutex::new(Vec::new()));
            metadata.conn_link = Some(Arc::new(capture_link(output.clone())));
            let action = action::RedirectHeader::new(
                r"^http://example\.com",
                format!("http://127.0.0.1:{port}"),
            )
            .expect("action");
            // `execute` is synchronous; on the multi-thread runtime the
            // client runs under `block_in_place`.
            let contine = action.execute(&mut metadata).expect("execute");
            (contine, output)
        }));
    }

    let joined = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        timer.await.expect("timer");
        let mut results = Vec::new();
        for redirect in redirects {
            results.push(redirect.await.expect("redirect task"));
        }
        results
    })
    .await
    .expect("redirects starved the timer task");

    for (contine, output) in joined {
        assert!(!contine);
        let relayed = output.lock().unwrap().clone();
        assert!(
            String::from_utf8_lossy(&relayed).starts_with("HTTP/1.1 200 OK"),
            "relayed: {:?}",
            String::from_utf8_lossy(&relayed)
        );
    }
}
