//! Tests for the ported `common` enums, interfaces and error types.

use std::io;

use ua3f_core::common::{
    ActionTarget, ActionType, Direction, RewriteDecision, RuleType, ServerError,
};

#[test]
fn test_rule_type_roundtrip() {
    let cases = [
        ("HEADER-KEYWORD", RuleType::HeaderKeyword),
        ("HEADER-REGEX", RuleType::HeaderRegex),
        ("IP-CIDR", RuleType::IpCidr),
        ("SRC-IP", RuleType::SrcIp),
        ("DEST-PORT", RuleType::DestPort),
        ("DOMAIN", RuleType::Domain),
        ("DOMAIN-KEYWORD", RuleType::DomainKeyword),
        ("DOMAIN-SUFFIX", RuleType::DomainSuffix),
        ("DOMAIN-SET", RuleType::DomainSet),
        ("URL-REGEX", RuleType::UrlRegex),
        ("FINAL", RuleType::Final),
    ];
    for (text, rule_type) in cases {
        assert_eq!(RuleType::parse(text), Some(rule_type), "parse {text}");
        assert_eq!(rule_type.as_str(), text);
        assert_eq!(rule_type.to_string(), text);
    }
    assert_eq!(
        RuleType::parse("header-keyword"),
        Some(RuleType::HeaderKeyword)
    );
    assert_eq!(RuleType::parse("unknown"), None);
}

#[test]
fn test_action_type_roundtrip() {
    let cases = [
        ("REPLACE", ActionType::Replace),
        ("REPLACE-REGEX", ActionType::ReplaceRegex),
        ("DELETE", ActionType::Delete),
        ("ADD", ActionType::Add),
        ("DIRECT", ActionType::Direct),
        ("REJECT", ActionType::Reject),
        ("DROP", ActionType::Drop),
        ("REDIRECT-302", ActionType::Redirect302),
        ("REDIRECT-307", ActionType::Redirect307),
        ("REDIRECT-HEADER", ActionType::RedirectHeader),
    ];
    for (text, action_type) in cases {
        assert_eq!(ActionType::parse(text), Some(action_type), "parse {text}");
        assert_eq!(action_type.as_str(), text);
        assert_eq!(action_type.to_string(), text);
    }
    assert_eq!(
        ActionType::parse("replace-regex"),
        Some(ActionType::ReplaceRegex)
    );
    assert_eq!(ActionType::parse("unknown"), None);
}

#[test]
fn test_action_target_roundtrip() {
    assert_eq!(ActionTarget::parse("HEADER"), Some(ActionTarget::Header));
    assert_eq!(ActionTarget::parse("body"), Some(ActionTarget::Body));
    assert_eq!(ActionTarget::parse("URL"), Some(ActionTarget::Url));
    assert_eq!(ActionTarget::parse("cookie"), None);
    assert_eq!(ActionTarget::Header.as_str(), "HEADER");
}

#[test]
fn test_direction_roundtrip() {
    assert_eq!(Direction::default(), Direction::Dual);
    assert_eq!(Direction::parse("DUAL"), Some(Direction::Dual));
    assert_eq!(Direction::parse("BOTH"), Some(Direction::Dual));
    assert_eq!(Direction::parse(""), Some(Direction::Dual));
    assert_eq!(Direction::parse("REQUEST"), Some(Direction::Request));
    assert_eq!(Direction::parse("response"), Some(Direction::Response));
    assert_eq!(Direction::parse("invalid"), None);
    assert_eq!(Direction::Request.as_str(), "REQUEST");
    assert_eq!(Direction::Response.to_string(), "RESPONSE");
}

#[test]
fn test_rewrite_decision_default() {
    let decision = RewriteDecision::default();
    assert!(decision.action.is_none());
    assert!(decision.matched_rule.is_none());
    assert!(!decision.need_cache);
    assert!(!decision.need_skip);
    assert!(!decision.redirect);
    assert!(!decision.modified);
    assert!(!decision.has_ua);
    assert!(format!("{decision:?}").contains("RewriteDecision"));
}

#[test]
fn test_server_error_from_io() {
    let error = ServerError::from(io::Error::other("boom"));
    assert!(matches!(error, ServerError::Io(_)));
    assert_eq!(error.to_string(), "boom");

    let custom = ServerError::Message("custom".to_string());
    assert_eq!(custom.to_string(), "custom");
}
