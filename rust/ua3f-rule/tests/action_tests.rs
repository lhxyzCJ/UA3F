//! Port of the `internal/rule/action` tests plus coverage for the factories.

use http::header::{HeaderValue, CONTENT_LENGTH, USER_AGENT};
use http::{Method, StatusCode, Uri};
use ua3f_core::common::{
    Action, ActionType, Direction, HttpRequest, HttpResponse, Metadata,
};
use ua3f_core::config::Rule;

use ua3f_rule::action::{
    self, BodyReplaceRegex, Direct, Drop, HeaderAdd, HeaderDelete, HeaderReplace,
    HeaderReplaceRegex, Reject,
};

fn metadata_with_request(host: &str, user_agent: &str) -> Metadata {
    let mut metadata = Metadata::new();
    let mut request = HttpRequest::new(
        Method::GET,
        Uri::from_static("http://example.com/path?q=1"),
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
fn header_replace_regex_returns_none_on_invalid_pattern() {
    assert!(HeaderReplaceRegex::new(
        None,
        "User-Agent",
        "(",
        "x",
        false,
        Direction::Request
    )
    .is_none());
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
    let action = BodyReplaceRegex::new(None, "hello", "goodbye", true, Direction::Response).unwrap();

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
    let mut request = ua3f_core::common::HttpRequest::new(
        http::Method::GET,
        http::Uri::from_static("/"),
    );
    request
        .headers
        .insert("x-empty", http::HeaderValue::from_static(""));
    metadata.request = Some(request);
    let result = action
        .execute(&mut metadata)
        .expect("delete empty header");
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
