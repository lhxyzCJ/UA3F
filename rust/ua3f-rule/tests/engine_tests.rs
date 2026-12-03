//! Port of `internal/rule/engine_test.go` plus direction/index coverage.

use http::header::{HeaderValue, USER_AGENT};
use http::{Method, Uri};
use ua3f_core::common::{ActionTarget, Direction, HttpRequest, Metadata};
use ua3f_core::config::Rule as RuleConfig;

use ua3f_rule::engine::Engine;

fn metadata_with_user_agent(user_agent: &str) -> Metadata {
    let mut metadata = Metadata::new();
    let mut request = HttpRequest::new(Method::GET, Uri::from_static("http://example.com/"));
    request.host = "example.com".to_string();
    request.remote_addr = "127.0.0.1:5000".to_string();
    request
        .headers
        .insert(USER_AGENT, HeaderValue::from_str(user_agent).unwrap());
    metadata.update_request(request);
    metadata
}

fn replace_user_agent_rule() -> RuleConfig {
    RuleConfig {
        rule_type: "FINAL".to_string(),
        action: "REPLACE".to_string(),
        rewrite_header: "User-Agent".to_string(),
        rewrite_value: "REWRITTEN".to_string(),
        ..RuleConfig::default()
    }
}

#[test]
fn enabled_rule_participates_in_matching() {
    for source in ["yaml", "json"] {
        for state in ["omitted", "true", "false"] {
            let mut rule = replace_user_agent_rule();
            if state != "omitted" {
                rule.enabled = Some(state == "true");
            }

            let (rules_json, rule_set) = if source == "yaml" {
                (String::new(), Some(vec![rule]))
            } else {
                (serde_json::to_string(&[rule]).unwrap(), None)
            };
            let engine =
                Engine::new(&rules_json, rule_set.as_deref(), None, ActionTarget::Header).unwrap();

            let mut metadata = metadata_with_user_agent("ORIGINAL");
            let (matched, _) = engine.match_with_rule_index(&mut metadata, 0, Direction::Request);

            if state == "false" {
                assert_eq!(engine.rules_count(), 0, "{source}/{state}");
                assert!(matched.is_none(), "{source}/{state}");
                assert!(!engine.serve_request(), "{source}/{state}");
            } else {
                assert_eq!(engine.rules_count(), 1, "{source}/{state}");
                assert!(engine.serve_request(), "{source}/{state}");
                let matched = matched.expect("rule should match");
                matched.action().execute(&mut metadata).unwrap();
                assert_eq!(
                    metadata.request.as_ref().unwrap().headers[USER_AGENT],
                    "REWRITTEN",
                    "{source}/{state}"
                );
            }
        }
    }
}

#[test]
fn invalid_rules_are_skipped() {
    let rules = vec![
        RuleConfig {
            rule_type: "FINAL".to_string(),
            action: "UNKNOWN".to_string(),
            ..RuleConfig::default()
        },
        replace_user_agent_rule(),
    ];
    let engine = Engine::new("", Some(&rules), None, ActionTarget::Header).unwrap();
    assert_eq!(engine.rules_count(), 1);
}

#[test]
fn json_rules_are_parsed_with_snake_case_keys() {
    // The Go engine unmarshals the JSON form of config.Rule (snake_case keys).
    let rules_json = r#"[
        {
            "type": "FINAL",
            "action": "REPLACE",
            "rewrite_header": "User-Agent",
            "rewrite_value": "REWRITTEN"
        }
    ]"#;
    let engine = Engine::new(rules_json, None, None, ActionTarget::Header).unwrap();
    assert_eq!(engine.rules_count(), 1);

    let mut metadata = metadata_with_user_agent("ORIGINAL");
    let (matched, index) = engine.match_with_rule_index(&mut metadata, 0, Direction::Request);
    assert!(matched.is_some());
    assert_eq!(index, 0);
}

#[test]
fn invalid_json_returns_an_error() {
    assert!(Engine::new("not json", None, None, ActionTarget::Header).is_err());
}

#[test]
fn json_rule_list_matches_go_encoding_json() {
    // Top-level `null` is an empty rule list (Go decodes it into a nil slice).
    let engine = Engine::new("null", None, None, ActionTarget::Header).unwrap();
    assert_eq!(engine.rules_count(), 0);
    assert!(!engine.serve_request());

    // Case-insensitive keys and null string/continue fields.
    let engine = Engine::new(
        r#"[{"TYPE":"FINAL","ACTION":"REPLACE","REWRITE_HEADER":"User-Agent",
             "RewriteValue":"REWRITTEN","match_value":null,"continue":null}]"#,
        None,
        None,
        ActionTarget::Header,
    )
    .unwrap();
    assert_eq!(engine.rules_count(), 1);

    // `[null]` is a clear error instead of Go's panic.
    assert!(Engine::new("[null]", None, None, ActionTarget::Header).is_err());
    // An object where a slice is expected is an error.
    assert!(Engine::new(r#"{"type":"FINAL"}"#, None, None, ActionTarget::Header).is_err());
}

#[test]
fn direction_filters_rules() {
    let mut response_rule = replace_user_agent_rule();
    response_rule.rewrite_direction = "RESPONSE".to_string();
    let request_rule = replace_user_agent_rule();

    let engine = Engine::new(
        "",
        Some(&[response_rule, request_rule]),
        None,
        ActionTarget::Header,
    )
    .unwrap();
    assert_eq!(engine.rules_count(), 2);
    assert!(engine.serve_request());
    assert!(engine.serve_response());

    let mut metadata = metadata_with_user_agent("ORIGINAL");
    let (matched, index) = engine.match_with_rule_index(&mut metadata, 0, Direction::Request);
    let matched = matched.expect("request rule should match");
    assert_eq!(index, 1);
    assert_eq!(matched.action().direction(), Direction::Request);

    let mut metadata = metadata_with_user_agent("ORIGINAL");
    let (matched, index) = engine.match_with_rule_index(&mut metadata, 0, Direction::Response);
    let matched = matched.expect("response rule should match");
    assert_eq!(index, 0);
    assert_eq!(matched.action().direction(), Direction::Response);
}

#[test]
fn out_of_range_start_index_does_not_match() {
    let engine = Engine::new(
        "",
        Some(&[replace_user_agent_rule()]),
        None,
        ActionTarget::Header,
    )
    .unwrap();
    let mut metadata = metadata_with_user_agent("ORIGINAL");

    assert!(engine
        .match_with_rule_index(&mut metadata, -1, Direction::Request)
        .0
        .is_none());
    assert!(engine
        .match_with_rule_index(&mut metadata, 1, Direction::Request)
        .0
        .is_none());
    assert!(engine
        .match_with_rule_index(&mut metadata, 5, Direction::Request)
        .0
        .is_none());
}

#[test]
fn no_matching_rule_returns_none() {
    let mut rule = replace_user_agent_rule();
    rule.rule_type = "DOMAIN".to_string();
    rule.match_value = "other.example".to_string();
    let engine = Engine::new("", Some(&[rule]), None, ActionTarget::Header).unwrap();

    let mut metadata = metadata_with_user_agent("ORIGINAL");
    let (matched, index) = engine.match_with_rule_index(&mut metadata, 0, Direction::Request);
    assert!(matched.is_none());
    assert_eq!(index, -1);
}
