//! Port of `internal/config/config_test.go`.

use ua3f_core::config::{
    from_file, from_yaml_str, generate_template_config_to, parse_rule_list_json, ConfigError,
    RewriteMode, ServerMode, Settings, DEFAULT_TTL,
};

fn assert_err(yaml: &str) {
    let result = from_yaml_str(yaml);
    assert!(result.is_err(), "expected error, got {result:?}");
}

fn settings_from_yaml(yaml: &str) -> Settings {
    let mut settings = Settings::new();
    settings.merge_yaml_str(yaml).expect("YAML should merge");
    settings
}

#[test]
fn test_default_config() {
    let cfg = from_yaml_str("").expect("defaults should build");

    assert_eq!(cfg.server_mode, ServerMode::Socks5);
    assert_eq!(cfg.bind_address, "127.0.0.1");
    assert_eq!(cfg.port, 1080);
    assert_eq!(cfg.log_level, "info");
    assert_eq!(cfg.rewrite_mode, RewriteMode::Global);
    assert_eq!(cfg.user_agent, "FFF");
    assert_eq!(cfg.user_agent_regex, "");
    assert!(!cfg.user_agent_partial_replace);
    assert!(!cfg.ttl);
    assert_eq!(cfg.l3_rewrite.ttl_value, DEFAULT_TTL);
    assert!(!cfg.ipid);
    assert!(!cfg.tcp_timestamp);
    assert!(!cfg.tcp_initial_window);
    assert!(!cfg.desync.reorder);
    assert_eq!(cfg.desync.reorder_bytes, 1500u32);
    assert_eq!(cfg.desync.reorder_packets, 8u32);
    assert!(!cfg.desync.inject);
    assert_eq!(cfg.desync.inject_ttl, 3u8);
}

#[test]
fn test_config_from_file() {
    let yaml = r#"
server-mode: HTTP
bind-address: 0.0.0.0
port: 8080
log-level: debug
rewrite-mode: RULE
user-agent: "TestAgent"
user-agent-regex: "(Android|iOS)"
user-agent-partial-replace: true
l3-rewrite:
  ttl: true
  ttl-value: 128
ipid: true
tcp_timestamp: true
tcp_initial_window: true
desync:
  reorder: true
  reorder-bytes: 16
  reorder-packets: 3000
  inject: true
  inject-ttl: 5
  desync-ports: "80,443"
"#;
    let cfg = from_yaml_str(yaml).expect("config should parse");

    assert_eq!(cfg.server_mode, ServerMode::Http);
    assert_eq!(cfg.bind_address, "0.0.0.0");
    assert_eq!(cfg.port, 8080);
    assert_eq!(cfg.log_level, "debug");
    assert_eq!(cfg.rewrite_mode, RewriteMode::Rule);
    assert_eq!(cfg.user_agent, "TestAgent");
    assert_eq!(cfg.user_agent_regex, "(Android|iOS)");
    assert!(cfg.user_agent_partial_replace);
    assert!(cfg.ttl);
    assert_eq!(cfg.l3_rewrite.ttl_value, 128);
    assert!(cfg.ipid);
    assert!(cfg.tcp_timestamp);
    assert!(cfg.tcp_initial_window);
    assert!(cfg.desync.reorder);
    assert_eq!(cfg.desync.reorder_bytes, 16);
    assert_eq!(cfg.desync.reorder_packets, 3000);
    assert!(cfg.desync.inject);
    assert_eq!(cfg.desync.inject_ttl, 5);
    assert_eq!(cfg.desync.desync_ports, "80,443");
}

#[test]
fn test_header_rules_from_file() {
    let yaml = r#"
server-mode: SOCKS5
bind-address: 127.0.0.1
port: 1080
log-level: info
rewrite-mode: RULE
user-agent: FFF

header-rewrite:
  - type: DEST-PORT
    match-value: "22"
    action: DIRECT
  - type: HEADER-KEYWORD
    match-header: "User-Agent"
    match-value: "MicroMessenger Client"
    action: DIRECT
  - type: FINAL
    action: REPLACE
    rewrite-header: "User-Agent"
    rewrite-value: "FFF"
"#;
    let cfg = from_yaml_str(yaml).expect("config should parse");
    assert_eq!(cfg.header_rules.len(), 3);

    let first = &cfg.header_rules[0];
    assert_eq!(first.rule_type, "DEST-PORT");
    assert_eq!(first.match_value, "22");
    assert_eq!(first.action, "DIRECT");

    let second = &cfg.header_rules[1];
    assert_eq!(second.rule_type, "HEADER-KEYWORD");
    assert_eq!(second.match_header, "User-Agent");
    assert_eq!(second.match_value, "MicroMessenger Client");
    assert_eq!(second.action, "DIRECT");

    let third = &cfg.header_rules[2];
    assert_eq!(third.rule_type, "FINAL");
    assert_eq!(third.action, "REPLACE");
    assert_eq!(third.rewrite_header, "User-Agent");
    assert_eq!(third.rewrite_value, "FFF");
}

#[test]
fn test_body_rules_from_file() {
    let yaml = r#"
server-mode: SOCKS5
bind-address: 127.0.0.1
port: 1080
log-level: info
rewrite-mode: RULE
user-agent: FFF

body-rewrite:
  - type: URL-REGEX
    match-value: "^http://example.com"
    action: REPLACE-REGEX
    rewrite-direction: RESPONSE
    rewrite-regex: "OldValue"
    rewrite-value: "NewValue"
"#;
    let cfg = from_yaml_str(yaml).expect("config should parse");
    assert_eq!(cfg.body_rules.len(), 1);
    let rule = &cfg.body_rules[0];
    assert_eq!(rule.rule_type, "URL-REGEX");
    assert_eq!(rule.match_value, "^http://example.com");
    assert_eq!(rule.action, "REPLACE-REGEX");
    assert_eq!(rule.rewrite_direction, "RESPONSE");
    assert_eq!(rule.rewrite_regex, "OldValue");
    assert_eq!(rule.rewrite_value, "NewValue");
}

#[test]
fn test_url_redirect_rules_from_file() {
    let yaml = r#"
server-mode: SOCKS5
bind-address: 127.0.0.1
port: 1080
log-level: info
rewrite-mode: RULE
user-agent: FFF

url-redirect:
  - type: URL-REGEX
    match-value: "^http://example.com/old"
    action: REDIRECT-302
    rewrite-regex: "^http://example.com/old(.*)"
    rewrite-value: "http://example.com/new$1"
  - type: URL-REGEX
    match-value: "^http://test.com/"
    action: REDIRECT-307
    rewrite-regex: "^http://test.com/(.*)"
    rewrite-value: "http://test.com:8080/$1"
"#;
    let cfg = from_yaml_str(yaml).expect("config should parse");
    assert_eq!(cfg.url_redirect_rules.len(), 2);
    assert_eq!(cfg.url_redirect_rules[0].action, "REDIRECT-302");
    assert_eq!(cfg.url_redirect_rules[1].action, "REDIRECT-307");
}

#[test]
fn test_case_normalization() {
    let mut settings = Settings::new();
    settings.set_str("server-mode", "http");
    settings.set_str("log-level", "DEBUG");
    settings.set_str("rewrite-mode", "rule");

    let cfg = settings.to_config().expect("config should parse");
    assert_eq!(cfg.server_mode, ServerMode::Http);
    assert_eq!(cfg.log_level, "debug");
    assert_eq!(cfg.rewrite_mode, RewriteMode::Rule);
}

#[test]
fn test_backward_compat_rules() {
    for value in ["RULES", "rules", "RULES"] {
        let mut settings = Settings::new();
        settings.set_str("rewrite-mode", value);
        let cfg = settings.to_config().expect("RULES should map to RULE");
        assert_eq!(cfg.rewrite_mode, RewriteMode::Rule);
    }
}

#[test]
fn test_all_server_modes() {
    let cases = [
        ("HTTP", ServerMode::Http),
        ("SOCKS5", ServerMode::Socks5),
        ("TPROXY", ServerMode::Tproxy),
        ("REDIRECT", ServerMode::Redirect),
        ("NFQUEUE", ServerMode::Nfqueue),
        ("http", ServerMode::Http),
        ("socks5", ServerMode::Socks5),
        ("tproxy", ServerMode::Tproxy),
        ("redirect", ServerMode::Redirect),
        ("nfqueue", ServerMode::Nfqueue),
    ];
    for (input, expected) in cases {
        let mut settings = Settings::new();
        settings.set_str("server-mode", input);
        let cfg = settings.to_config().expect("mode should parse");
        assert_eq!(cfg.server_mode, expected, "input {input}");
    }
}

#[test]
fn test_all_rewrite_modes() {
    let cases = [
        ("GLOBAL", RewriteMode::Global),
        ("DIRECT", RewriteMode::Direct),
        ("RULE", RewriteMode::Rule),
        ("global", RewriteMode::Global),
        ("direct", RewriteMode::Direct),
        ("rule", RewriteMode::Rule),
        ("RULES", RewriteMode::Rule),
        ("rules", RewriteMode::Rule),
    ];
    for (input, expected) in cases {
        let mut settings = Settings::new();
        settings.set_str("rewrite-mode", input);
        let cfg = settings.to_config().expect("mode should parse");
        assert_eq!(cfg.rewrite_mode, expected, "input {input}");
    }
}

#[test]
fn test_validation_invalid_server_mode() {
    let mut settings = Settings::new();
    settings.set_str("server-mode", "INVALID");
    assert!(settings.to_config().is_err());
}

#[test]
fn test_validation_invalid_port() {
    for port in [0i64, -1, 70000] {
        let mut settings = Settings::new();
        settings.set_i64("port", port);
        let result = settings.to_config();
        assert!(result.is_err(), "port {port} should fail");
    }
}

#[test]
fn test_validation_ttl_value() {
    let cases = [
        ("1", None),
        ("255", None),
        ("\"128\"", None),
        ("0", Some(())),
        ("256", Some(())),
        ("257", Some(())),
        ("300", Some(())),
        ("511", Some(())),
        ("-1", Some(())),
        ("\"-1\"", Some(())),
        ("\"257\"", Some(())),
        ("\"1.5\"", Some(())),
    ];
    for (value, want_error) in cases {
        let yaml = format!("l3-rewrite:\n  ttl: true\n  ttl-value: {value}\n");
        let result = from_yaml_str(&yaml);
        if want_error.is_some() {
            assert!(result.is_err(), "ttl-value {value} should fail");
        } else {
            let cfg = result.expect("ttl-value should parse");
            let expected = match value {
                "\"128\"" => 128,
                "1" => 1,
                "255" => 255,
                _ => unreachable!(),
            };
            assert_eq!(cfg.l3_rewrite.ttl_value, expected);
        }
    }
}

#[test]
fn test_validation_invalid_log_level() {
    let mut settings = Settings::new();
    settings.set_str("log-level", "TRACE");
    assert!(settings.to_config().is_err());
}

#[test]
fn test_validation_invalid_rewrite_mode() {
    let mut settings = Settings::new();
    settings.set_str("rewrite-mode", "INVALID");
    assert!(settings.to_config().is_err());
}

#[test]
fn test_validation_invalid_bind_address() {
    let mut settings = Settings::new();
    settings.set_str("bind-address", "not-an-ip");
    assert!(settings.to_config().is_err());
}

#[test]
fn test_validation_invalid_rule_type() {
    let yaml = r#"
server-mode: SOCKS5
bind-address: 127.0.0.1
port: 1080
log-level: info
rewrite-mode: RULE
user-agent: FFF

header-rewrite:
  - type: INVALID-TYPE
    match-value: "test"
    action: DIRECT
"#;
    assert_err(yaml);
}

#[test]
fn test_validation_invalid_rule_action() {
    let yaml = r#"
server-mode: SOCKS5
bind-address: 127.0.0.1
port: 1080
log-level: info
rewrite-mode: RULE
user-agent: FFF

header-rewrite:
  - type: FINAL
    action: INVALID-ACTION
    rewrite-header: "User-Agent"
    rewrite-value: "FFF"
"#;
    assert_err(yaml);
}

#[test]
fn test_validation_missing_match_value_for_dest_port() {
    let yaml = r#"
server-mode: SOCKS5
bind-address: 127.0.0.1
port: 1080
log-level: info
rewrite-mode: RULE
user-agent: FFF

header-rewrite:
  - type: DEST-PORT
    action: DIRECT
"#;
    assert_err(yaml);
}

#[test]
fn test_validation_missing_match_header_for_header_keyword() {
    let yaml = r#"
server-mode: SOCKS5
bind-address: 127.0.0.1
port: 1080
log-level: info
rewrite-mode: RULE
user-agent: FFF

header-rewrite:
  - type: HEADER-KEYWORD
    match-value: "test"
    action: DIRECT
"#;
    assert_err(yaml);
}

#[test]
fn test_validation_invalid_rewrite_direction() {
    let yaml = r#"
server-mode: SOCKS5
bind-address: 127.0.0.1
port: 1080
log-level: info
rewrite-mode: RULE
user-agent: FFF

header-rewrite:
  - type: FINAL
    action: REPLACE
    rewrite-header: "User-Agent"
    rewrite-value: "FFF"
    rewrite-direction: INVALID
"#;
    assert_err(yaml);
}

#[test]
fn test_valid_port_boundaries() {
    for port in [1i64, 65535, 8080] {
        let mut settings = Settings::new();
        settings.set_i64("port", port);
        let cfg = settings.to_config().expect("port should be valid");
        assert_eq!(cfg.port as i64, port);
    }
}

#[test]
fn test_config_file_overrides_defaults() {
    let yaml = r#"
port: 9090
user-agent: "CustomUA"
"#;
    let cfg = from_yaml_str(yaml).expect("config should parse");
    assert_eq!(cfg.port, 9090);
    assert_eq!(cfg.user_agent, "CustomUA");
    assert_eq!(cfg.server_mode, ServerMode::Socks5);
    assert_eq!(cfg.bind_address, "127.0.0.1");
}

#[test]
fn test_settings_override_config_file() {
    let mut settings = settings_from_yaml(
        r#"
server-mode: HTTP
port: 9090
user-agent: "FileUA"
"#,
    );
    settings.set_i64("port", 7070);
    settings.set_str("user-agent", "CLIUA");

    let cfg = settings.to_config().expect("config should parse");
    assert_eq!(cfg.port, 7070);
    assert_eq!(cfg.user_agent, "CLIUA");
    assert_eq!(cfg.server_mode, ServerMode::Http);
}

#[test]
fn test_env_overrides_default() {
    let mut settings = Settings::new();
    settings.set_str("user-agent", "EnvUA");
    settings.set_i64("port", 3333);

    let cfg = settings.to_config().expect("config should parse");
    assert_eq!(cfg.user_agent, "EnvUA");
    assert_eq!(cfg.port, 3333);
}

#[test]
fn test_desync_config_from_file() {
    let yaml = r#"
server-mode: SOCKS5
bind-address: 127.0.0.1
port: 1080
log-level: info
rewrite-mode: GLOBAL
user-agent: FFF

desync:
  reorder: true
  reorder-bytes: 32
  reorder-packets: 500
  inject: true
  inject-ttl: 10
  desync-ports: "80,443,8080"
"#;
    let cfg = from_yaml_str(yaml).expect("config should parse");
    assert!(cfg.desync.reorder);
    assert_eq!(cfg.desync.reorder_bytes, 32);
    assert_eq!(cfg.desync.reorder_packets, 500);
    assert!(cfg.desync.inject);
    assert_eq!(cfg.desync.inject_ttl, 10);
    assert_eq!(cfg.desync.desync_ports, "80,443,8080");
}

#[test]
fn test_rule_continue_flag() {
    let yaml = r#"
server-mode: SOCKS5
bind-address: 127.0.0.1
port: 1080
log-level: info
rewrite-mode: RULE
user-agent: FFF

header-rewrite:
  - type: HEADER-KEYWORD
    match-header: "User-Agent"
    match-value: "Test"
    action: REPLACE
    rewrite-header: "User-Agent"
    rewrite-value: "Replaced"
    continue: true
  - type: FINAL
    action: REPLACE
    rewrite-header: "User-Agent"
    rewrite-value: "FFF"
"#;
    let cfg = from_yaml_str(yaml).expect("config should parse");
    assert_eq!(cfg.header_rules.len(), 2);
    assert!(cfg.header_rules[0].continue_);
    assert!(!cfg.header_rules[1].continue_);
}

#[test]
fn test_rule_enabled_flag() {
    let yaml = r#"
server-mode: SOCKS5
bind-address: 127.0.0.1
port: 1080
log-level: info
rewrite-mode: RULE
user-agent: FFF

header-rewrite:
  - type: FINAL
    action: REPLACE
    rewrite-header: "User-Agent"
    rewrite-value: "FFF"
    enabled: true
  - type: DEST-PORT
    match-value: "22"
    action: DIRECT
    enabled: false
  - type: FINAL
    action: DIRECT
"#;
    let cfg = from_yaml_str(yaml).expect("config should parse");
    assert_eq!(cfg.header_rules.len(), 3);
    assert_eq!(cfg.header_rules[0].enabled, Some(true));
    assert_eq!(cfg.header_rules[1].enabled, Some(false));
    assert_eq!(cfg.header_rules[2].enabled, None);
}

#[test]
fn test_header_regex_rule() {
    let yaml = r#"
server-mode: SOCKS5
bind-address: 127.0.0.1
port: 1080
log-level: info
rewrite-mode: RULE
user-agent: FFF

header-rewrite:
  - type: HEADER-REGEX
    match-header: "User-Agent"
    match-value: "(Apple|Android)"
    action: REPLACE-REGEX
    rewrite-header: "User-Agent"
    rewrite-regex: "(Apple|Android)"
    rewrite-value: "FFF"
"#;
    let cfg = from_yaml_str(yaml).expect("config should parse");
    assert_eq!(cfg.header_rules.len(), 1);
    let rule = &cfg.header_rules[0];
    assert_eq!(rule.rule_type, "HEADER-REGEX");
    assert_eq!(rule.match_header, "User-Agent");
    assert_eq!(rule.rewrite_regex, "(Apple|Android)");
}

#[test]
fn test_empty_rules() {
    let yaml = r#"
server-mode: SOCKS5
bind-address: 127.0.0.1
port: 1080
log-level: info
rewrite-mode: GLOBAL
user-agent: FFF
"#;
    let cfg = from_yaml_str(yaml).expect("config should parse");
    assert!(cfg.header_rules.is_empty());
    assert!(cfg.body_rules.is_empty());
    assert!(cfg.url_redirect_rules.is_empty());
}

#[test]
fn test_delete_action() {
    let yaml = r#"
server-mode: SOCKS5
bind-address: 127.0.0.1
port: 1080
log-level: info
rewrite-mode: RULE
user-agent: FFF

header-rewrite:
  - type: FINAL
    action: DELETE
    rewrite-header: "X-Unwanted"
"#;
    let cfg = from_yaml_str(yaml).expect("config should parse");
    assert_eq!(cfg.header_rules.len(), 1);
    assert_eq!(cfg.header_rules[0].action, "DELETE");
}

#[test]
fn test_redirect_header_action() {
    let yaml = r#"
server-mode: SOCKS5
bind-address: 127.0.0.1
port: 1080
log-level: info
rewrite-mode: RULE
user-agent: FFF

url-redirect:
  - type: URL-REGEX
    match-value: "^http://example.com"
    action: REDIRECT-HEADER
    rewrite-regex: "^http://example.com(.*)"
    rewrite-value: "http://new.example.com$1"
"#;
    let cfg = from_yaml_str(yaml).expect("config should parse");
    assert_eq!(cfg.url_redirect_rules.len(), 1);
    assert_eq!(cfg.url_redirect_rules[0].action, "REDIRECT-HEADER");
}

#[test]
fn test_validation_missing_rewrite_regex_for_replace_regex() {
    let yaml = r#"
server-mode: SOCKS5
bind-address: 127.0.0.1
port: 1080
log-level: info
rewrite-mode: RULE
user-agent: FFF

header-rewrite:
  - type: HEADER-REGEX
    match-header: "User-Agent"
    match-value: "(Test)"
    action: REPLACE-REGEX
    rewrite-header: "User-Agent"
    rewrite-value: "FFF"
"#;
    assert_err(yaml);
}

#[test]
fn test_validation_missing_rewrite_value_for_replace() {
    let yaml = r#"
server-mode: SOCKS5
bind-address: 127.0.0.1
port: 1080
log-level: info
rewrite-mode: RULE
user-agent: FFF

header-rewrite:
  - type: FINAL
    action: REPLACE
    rewrite-header: "User-Agent"
"#;
    assert_err(yaml);
}

#[test]
fn test_multiple_rule_types() {
    let yaml = r#"
server-mode: SOCKS5
bind-address: 127.0.0.1
port: 1080
log-level: info
rewrite-mode: RULE
user-agent: FFF

header-rewrite:
  - type: DOMAIN-SUFFIX
    match-value: "example.com"
    action: ADD
    rewrite-direction: REQUEST
    rewrite-header: "X-Custom"
    rewrite-value: "test"
  - type: DOMAIN-KEYWORD
    match-value: "example"
    action: DIRECT
  - type: DOMAIN
    match-value: "exact.example.com"
    action: DIRECT
  - type: IP-CIDR
    match-value: "192.168.0.0/16"
    action: DIRECT
  - type: SRC-IP
    match-value: "10.0.0.1"
    action: DROP
  - type: URL-REGEX
    match-value: "^http://test"
    action: DIRECT
  - type: FINAL
    action: REPLACE
    rewrite-header: "User-Agent"
    rewrite-value: "FFF"
"#;
    let cfg = from_yaml_str(yaml).expect("config should parse");
    assert_eq!(cfg.header_rules.len(), 7);
    let expected = [
        "DOMAIN-SUFFIX",
        "DOMAIN-KEYWORD",
        "DOMAIN",
        "IP-CIDR",
        "SRC-IP",
        "URL-REGEX",
        "FINAL",
    ];
    for (index, rule_type) in expected.iter().enumerate() {
        assert_eq!(&cfg.header_rules[index].rule_type, rule_type);
    }
}

#[test]
fn test_legacy_l3_merge() {
    let yaml = r#"
l3-rewrite:
  ttl: true
  ttl-value: 100
  ipid: true
  tcpts: true
  tcpwin: true
tcp_timestamp: false
"#;
    let cfg = from_yaml_str(yaml).expect("config should parse");
    assert!(cfg.ttl);
    assert!(cfg.l3_rewrite.ttl);
    assert!(cfg.ipid);
    assert!(cfg.l3_rewrite.ipid);
    assert!(cfg.tcp_timestamp);
    assert!(cfg.l3_rewrite.tcpts);
    assert!(cfg.tcp_initial_window);
    assert!(cfg.l3_rewrite.tcpwin);
}

#[test]
fn test_weak_typing() {
    let yaml = r#"
server-mode: http
port: "8080"
user-agent: 123
user-agent-partial-replace: "true"
l3-rewrite:
  ttl-value: "128"
"#;
    let cfg = from_yaml_str(yaml).expect("weak typing should parse");
    assert_eq!(cfg.server_mode, ServerMode::Http);
    assert_eq!(cfg.port, 8080);
    assert_eq!(cfg.user_agent, "123");
    assert!(cfg.user_agent_partial_replace);
    assert_eq!(cfg.l3_rewrite.ttl_value, 128);
}

#[test]
fn test_invalid_yaml() {
    let result = from_yaml_str("server-mode: [");
    assert!(matches!(result, Err(ConfigError::Yaml(_))));
}

#[test]
fn test_template_config() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("config.yaml");

    let generated =
        generate_template_config_to(true, &path).expect("template config should generate");
    assert!(path.exists(), "template config file should be written");

    let text = std::fs::read_to_string(&path).expect("template config should be readable");
    assert!(text.contains("server-mode: SOCKS5"));

    let reparsed = from_yaml_str(&text).expect("generated template should parse back");
    assert_eq!(reparsed.server_mode, ServerMode::Socks5);
    assert_eq!(reparsed.port, 1080);
    assert_eq!(reparsed.header_rules.len(), 1);
    assert_eq!(reparsed.header_rules[0].rule_type, "FINAL");
    assert_eq!(reparsed.body_rules.len(), 1);
    assert_eq!(reparsed.body_rules[0].action, "REPLACE-REGEX");
    assert_eq!(reparsed.url_redirect_rules.len(), 1);
    assert_eq!(reparsed.url_redirect_rules[0].action, "REDIRECT-302");
    assert_eq!(generated.header_rules, reparsed.header_rules);

    let unwritten = generate_template_config_to(false, &dir.path().join("other.yaml"))
        .expect("template config should build without writing");
    assert_eq!(unwritten, generated);
}

#[test]
fn test_config_error_messages() {
    let err = from_yaml_str("port: 0").expect_err("port 0 should fail");
    let message = err.to_string();
    assert!(message.contains("config validation failed"), "{message}");
}

// ---------------------------------------------------------------------------
// Viper-compatible YAML key handling (B6)
// ---------------------------------------------------------------------------

#[test]
fn test_yaml_keys_are_case_insensitive() {
    let cfg = from_yaml_str(
        r#"
Port: 9090
SERVER-MODE: HTTP
LOG-LEVEL: DEBUG
l3-rewrite:
  TTL: true
  TTL-VALUE: 128
DESYNC:
  REORDER: true
  INJECT-TTL: 7
"#,
    )
    .expect("capitalised YAML keys should be accepted");

    assert_eq!(cfg.port, 9090);
    assert_eq!(cfg.server_mode, ServerMode::Http);
    assert_eq!(cfg.log_level, "debug");
    assert!(cfg.ttl);
    assert_eq!(cfg.l3_rewrite.ttl_value, 128);
    assert!(cfg.desync.reorder);
    assert_eq!(cfg.desync.inject_ttl, 7);
}

#[test]
fn test_yaml_sequence_keys_are_case_insensitive() {
    let cfg = from_yaml_str(
        r#"
Header-Rewrite:
  - Type: HEADER-KEYWORD
    Match-Header: User-Agent
    Match-Value: Android
    Action: DIRECT
"#,
    )
    .expect("rule keys should be lowercased too");

    assert_eq!(cfg.header_rules.len(), 1);
    assert_eq!(cfg.header_rules[0].rule_type, "HEADER-KEYWORD");
    assert_eq!(cfg.header_rules[0].match_header, "User-Agent");
    assert_eq!(cfg.header_rules[0].match_value, "Android");
}

#[test]
fn test_yaml_dotted_keys_expand_to_nested_maps() {
    let cfg = from_yaml_str(
        r#"
l3-rewrite.ttl-value: 128
l3-rewrite.ttl: true
desync.reorder: true
desync.reorder-bytes: 42
mitm.enabled: true
"#,
    )
    .expect("dotted keys should expand");

    assert_eq!(cfg.l3_rewrite.ttl_value, 128);
    assert!(cfg.l3_rewrite.ttl);
    assert!(cfg.desync.reorder);
    assert_eq!(cfg.desync.reorder_bytes, 42);
    assert!(cfg.mitm.enabled);
}

#[test]
fn test_yaml_dotted_key_beats_explicit_nested_mapping() {
    for yaml in [
        "l3-rewrite:\n  ttl-value: 64\nl3-rewrite.ttl-value: 128\n",
        "l3-rewrite.ttl-value: 128\nl3-rewrite:\n  ttl-value: 64\n",
        "l3-rewrite:\n  ttl: true\n  ttl-value: 64\nl3-rewrite.ttl-value: 128\n",
    ] {
        let cfg = from_yaml_str(yaml).expect("dotted/nested merge should parse");
        assert_eq!(cfg.l3_rewrite.ttl_value, 128, "yaml: {yaml}");
    }
}

#[test]
fn test_yaml_dotted_key_through_null_section_is_applied() {
    // Go's Viper lookup is order-dependent for a null parent section; the
    // documented precedence favors the more specific dotted key, so it is
    // promoted into an empty mapping (a non-null scalar still blocks it).
    let cfg = from_yaml_str("desync: null\ndesync.reorder: true\n")
        .expect("null section with dotted sibling should parse");
    assert!(cfg.desync.reorder);
}

// ---------------------------------------------------------------------------
// Go strconv/mapstructure weak decoding (G4)
// ---------------------------------------------------------------------------

#[test]
fn test_go_strconv_integer_syntax() {
    let cases = [
        ("port: \"0x1F90\"", 8080),
        ("port: \"0b11111100000\"", 2016),
        ("port: \"0o17600\"", 8064),
        ("port: \"8_080\"", 8080),
        ("port: \"0_17720\"", 8144),
        ("port: \"0x_1F90\"", 8080),
        ("port: \"+8080\"", 8080),
        ("port: 1e3", 1000),
        ("port: true", 1),
    ];
    for (yaml, expected) in cases {
        let cfg = from_yaml_str(yaml).unwrap_or_else(|error| panic!("{yaml}: {error}"));
        assert_eq!(cfg.port as i64, expected, "yaml: {yaml}");
    }

    for yaml in [
        "port: \"08080\"",               // legacy octal with digit 8
        "port: \" 8080\"",               // no whitespace trimming
        "port: \"8080 \"",               // no whitespace trimming
        "port: \"1e3\"",                 // ParseInt does not accept floats
        "port: \"8080.0\"",              // ParseInt does not accept floats
        "port: \"80 80\"",               // inner whitespace
        "port: \"9223372036854775808\"", // ParseInt overflow
    ] {
        let result = from_yaml_str(yaml);
        assert!(
            matches!(result, Err(ConfigError::Unmarshal(_))),
            "{yaml} should fail to unmarshal, got {result:?}"
        );
    }
}

#[test]
fn test_go_strconv_bool_syntax() {
    let cases = [
        ("user-agent-partial-replace: \"T\"", true),
        ("user-agent-partial-replace: \"TRUE\"", true),
        ("user-agent-partial-replace: \"True\"", true),
        ("user-agent-partial-replace: \"F\"", false),
        ("user-agent-partial-replace: \"\"", false),
        ("user-agent-partial-replace: 2.5", true),
    ];
    for (yaml, expected) in cases {
        let cfg = from_yaml_str(yaml).unwrap_or_else(|error| panic!("{yaml}: {error}"));
        assert_eq!(cfg.user_agent_partial_replace, expected, "yaml: {yaml}");
    }

    for yaml in [
        "user-agent-partial-replace: \" true \"",
        "user-agent-partial-replace: \"yes\"",
        "user-agent-partial-replace: \"TrUe\"",
        "user-agent-partial-replace: \"2\"",
    ] {
        let result = from_yaml_str(yaml);
        assert!(
            matches!(result, Err(ConfigError::Unmarshal(_))),
            "{yaml} should fail to unmarshal, got {result:?}"
        );
    }
}

#[test]
fn test_go_uint_truncation_and_string_overflow() {
    let cases = [
        ("desync:\n  inject-ttl: 257\n", 1u8),
        ("desync:\n  inject-ttl: -2\n", 254),
        ("desync:\n  inject-ttl: -1.9\n", 255),
        ("desync:\n  inject-ttl: 1.9\n", 1),
        ("desync:\n  inject-ttl: \"\"\n", 0),
        ("desync:\n  inject-ttl: true\n", 1),
    ];
    for (yaml, expected) in cases {
        let cfg = from_yaml_str(yaml).unwrap_or_else(|error| panic!("{yaml}: {error}"));
        assert_eq!(cfg.desync.inject_ttl, expected, "yaml: {yaml}");
    }

    let cases = [
        ("desync:\n  reorder-bytes: -2\n", 4_294_967_294u32),
        ("desync:\n  reorder-bytes: 4294967296\n", 0),
        (
            "desync:\n  reorder-bytes: 9223372036854775807\n",
            4_294_967_295,
        ),
        ("desync:\n  reorder-bytes: 1500.9\n", 1500),
        ("desync:\n  reorder-bytes: 1e20\n", 0),
        ("desync:\n  reorder-bytes: \"1500\"\n", 1500),
    ];
    for (yaml, expected) in cases {
        let cfg = from_yaml_str(yaml).unwrap_or_else(|error| panic!("{yaml}: {error}"));
        assert_eq!(cfg.desync.reorder_bytes, expected, "yaml: {yaml}");
    }

    for yaml in [
        "desync:\n  inject-ttl: \"256\"\n",
        "desync:\n  inject-ttl: \"-2\"\n",
        "desync:\n  reorder-bytes: \"4294967296\"\n",
        "l3-rewrite:\n  ttl-value: \"+128\"\n",
    ] {
        let result = from_yaml_str(yaml);
        assert!(
            matches!(result, Err(ConfigError::Unmarshal(_))),
            "{yaml} should fail to unmarshal, got {result:?}"
        );
    }
}

#[test]
fn test_go_uint_hex_and_underscore_syntax() {
    let cases = [
        ("l3-rewrite:\n  ttl-value: \"0x80\"\n", 128u8),
        ("l3-rewrite:\n  ttl-value: \"0x_80\"\n", 128),
        ("l3-rewrite:\n  ttl-value: \"1_28\"\n", 128),
        ("l3-rewrite:\n  ttl-value: 0x80\n", 128),
        ("l3-rewrite:\n  ttl-value: true\n", 1),
        ("l3-rewrite:\n  ttl-value: 255\n", 255),
    ];
    for (yaml, expected) in cases {
        let cfg = from_yaml_str(yaml).unwrap_or_else(|error| panic!("{yaml}: {error}"));
        assert_eq!(cfg.l3_rewrite.ttl_value, expected, "yaml: {yaml}");
    }
}

#[test]
fn test_numbers_decode_to_strings_like_go() {
    let cases = [
        ("user-agent: 1.0\n", "1"),
        ("user-agent: 1e3\n", "1000"),
        (
            "user-agent: 1.2345678901234567e20\n",
            "123456789012345670000",
        ),
        ("user-agent: 1e-10\n", "0.0000000001"),
        ("user-agent: -0.0\n", "-0"),
        ("user-agent: false\n", "0"),
        ("user-agent: 123\n", "123"),
    ];
    for (yaml, expected) in cases {
        let cfg = from_yaml_str(yaml).unwrap_or_else(|error| panic!("{yaml}: {error}"));
        assert_eq!(cfg.user_agent, expected, "yaml: {yaml}");
    }
}

#[test]
fn test_single_rule_mapping_is_accepted_as_one_rule() {
    let cfg = from_yaml_str("header-rewrite: {type: FINAL, action: DIRECT}\n")
        .expect("a single rule mapping should decode as a one-element list");
    assert_eq!(cfg.header_rules.len(), 1);
    assert_eq!(cfg.header_rules[0].rule_type, "FINAL");
    assert_eq!(cfg.header_rules[0].action, "DIRECT");
    assert!(cfg.header_rules_present);
}

#[test]
fn test_port_raw_values_and_go_conversions() {
    let cases = [
        ("port: 9999999999\n", "max"),
        ("port: 9223372036854775808\n", "min"),
        ("port: -1.9\n", "min"),
        ("port: \"\"\n", "required"),
        ("port: false\n", "required"),
    ];
    for (yaml, tag) in cases {
        let error = from_yaml_str(yaml).expect_err("port should be rejected");
        assert!(
            error.to_string().contains(&format!("'{tag}' tag")),
            "{yaml}: {error}"
        );
    }
}

#[test]
fn test_ttl_value_uint_range_validation() {
    for (yaml, tag) in [
        ("l3-rewrite:\n  ttl-value: 0\n", "min"),
        ("l3-rewrite:\n  ttl-value: 256\n", "max"),
        ("l3-rewrite:\n  ttl-value: 257\n", "max"),
        ("l3-rewrite:\n  ttl-value: -1\n", "max"),
        ("l3-rewrite:\n  ttl-value: -1.9\n", "max"),
        ("l3-rewrite:\n  ttl-value: 18446744073709551615\n", "max"),
    ] {
        let error = from_yaml_str(yaml).expect_err("ttl-value should be rejected");
        assert!(
            error.to_string().contains(&format!("'{tag}' tag")),
            "{yaml}: {error}"
        );
    }
}

// ---------------------------------------------------------------------------
// YAML merge keys, BOM and multiple documents (G5/G6)
// ---------------------------------------------------------------------------

#[test]
fn test_yaml_merge_keys() {
    let cfg = from_yaml_str(
        r#"
base: &base
  server-mode: HTTP
  port: 18180
<<: *base
bind-address: 127.0.0.1
"#,
    )
    .expect("merge key should be resolved");
    assert_eq!(cfg.server_mode, ServerMode::Http);
    assert_eq!(cfg.port, 18180);

    let cfg = from_yaml_str(
        r#"
defaults: &defaults
  ttl: true
  ttl-value: 128
l3-rewrite:
  <<: *defaults
  ttl: false
"#,
    )
    .expect("nested merge key should be resolved");
    assert!(!cfg.l3_rewrite.ttl);
    assert_eq!(cfg.l3_rewrite.ttl_value, 128);
}

#[test]
fn test_yaml_bom_and_multiple_documents() {
    let cfg = from_yaml_str("\u{feff}port: 7777\n").expect("BOM should be ignored");
    assert_eq!(cfg.port, 7777);

    let cfg = from_yaml_str("port: 7777\n---\nport: 8888\n")
        .expect("only the first document should be read");
    assert_eq!(cfg.port, 7777);

    let cfg = from_yaml_str("\u{feff}---\nserver-mode: HTTP\n---\nport: 8888\n")
        .expect("BOM plus multiple documents should parse");
    assert_eq!(cfg.server_mode, ServerMode::Http);
    assert_eq!(cfg.port, 1080);
}

// ---------------------------------------------------------------------------
// Extension-based config parsing (G7)
// ---------------------------------------------------------------------------

#[test]
fn test_config_formats_are_selected_by_extension() {
    let dir = tempfile::tempdir().expect("tempdir");

    let yaml = dir.path().join("config.yaml");
    std::fs::write(&yaml, "port: 7001\nserver-mode: HTTP\n").expect("write yaml");
    let cfg = from_file(&yaml).expect("yaml should parse");
    assert_eq!(cfg.port, 7001);
    assert_eq!(cfg.server_mode, ServerMode::Http);

    let yml = dir.path().join("config.yml");
    std::fs::write(&yml, "port: 7002\n").expect("write yml");
    assert_eq!(from_file(&yml).expect("yml should parse").port, 7002);

    let json = dir.path().join("config.json");
    std::fs::write(
        &json,
        r#"{"Port": 7003, "SERVER-MODE": "HTTP", "l3-rewrite": {"TTL-VALUE": 128}}"#,
    )
    .expect("write json");
    let cfg = from_file(&json).expect("json should parse");
    assert_eq!(cfg.port, 7003);
    assert_eq!(cfg.server_mode, ServerMode::Http);
    assert_eq!(cfg.l3_rewrite.ttl_value, 128);

    let toml = dir.path().join("config.toml");
    std::fs::write(
        &toml,
        "port = 7004\nserver-mode = \"HTTP\"\n[l3-rewrite]\nttl-value = 128\n",
    )
    .expect("write toml");
    let cfg = from_file(&toml).expect("toml should parse");
    assert_eq!(cfg.port, 7004);
    assert_eq!(cfg.server_mode, ServerMode::Http);
    assert_eq!(cfg.l3_rewrite.ttl_value, 128);
}

#[test]
fn test_unknown_config_extension_is_rejected() {
    let dir = tempfile::tempdir().expect("tempdir");
    let txt = dir.path().join("config.txt");
    std::fs::write(&txt, "port: 7005\n").expect("write txt");
    let error = from_file(&txt).expect_err("txt should be rejected");
    assert_eq!(error.to_string(), "Unsupported Config Type \"txt\"");

    // Viper compares the extension case-sensitively.
    let upper = dir.path().join("config.YAML");
    std::fs::write(&upper, "port: 7006\n").expect("write uppercase yaml");
    let error = from_file(&upper).expect_err("uppercase extension should be rejected");
    assert_eq!(error.to_string(), "Unsupported Config Type \"YAML\"");

    let none = dir.path().join("config");
    std::fs::write(&none, "port: 7007\n").expect("write extensionless");
    let error = from_file(&none).expect_err("extensionless file should be rejected");
    assert_eq!(error.to_string(), "Unsupported Config Type \"\"");
}

#[test]
fn test_empty_json_file_is_rejected_but_empty_yaml_and_toml_are_not() {
    let dir = tempfile::tempdir().expect("tempdir");

    let yaml = dir.path().join("empty.yaml");
    std::fs::write(&yaml, "").expect("write yaml");
    assert_eq!(
        from_file(&yaml).expect("empty yaml should parse").port,
        1080
    );

    let toml = dir.path().join("empty.toml");
    std::fs::write(&toml, "").expect("write toml");
    assert_eq!(
        from_file(&toml).expect("empty toml should parse").port,
        1080
    );

    let json = dir.path().join("empty.json");
    std::fs::write(&json, "").expect("write json");
    let result = from_file(&json);
    assert!(
        matches!(result, Err(ConfigError::Json(_))),
        "empty json should fail: {result:?}"
    );
}

// ---------------------------------------------------------------------------
// Validation aggregation and tags (G16)
// ---------------------------------------------------------------------------

#[test]
fn test_port_validation_reports_max_for_large_values() {
    let error = from_yaml_str("port: 70000\n").expect_err("port should be rejected");
    let message = error.to_string();
    assert!(message.contains("'Config.Port'"), "{message}");
    assert!(message.contains("'Port'"), "{message}");
    assert!(message.contains("'max' tag"), "{message}");
}

#[test]
fn test_validation_collects_all_failures() {
    let error = from_yaml_str(
        r#"
bind-address: not-an-ip
port: 70000
log-level: TRACE
rewrite-mode: INVALID
l3-rewrite:
  ttl-value: 256
header-rewrite:
  - null
"#,
    )
    .expect_err("all invalid values should be rejected");
    let message = error.to_string();

    for needle in [
        "Config.BindAddress",
        "Config.Port",
        "Config.LogLevel",
        "Config.RewriteMode",
        "Config.L3Rewrite.TTLValue",
        "Config.HeaderRules[0].Type",
        "Config.HeaderRules[0].Action",
    ] {
        assert!(message.contains(needle), "missing {needle} in {message}");
    }
    // BindAddress, Port, LogLevel, RewriteMode, TTLValue, Type, Action.
    assert_eq!(message.lines().count(), 7, "{message}");
}

#[test]
fn test_server_mode_empty_reports_required() {
    let error = from_yaml_str("server-mode: \"\"\n").expect_err("empty mode should fail");
    assert!(error.to_string().contains("'required' tag"), "{error}");
}

// ---------------------------------------------------------------------------
// /config rule-list presence (G17)
// ---------------------------------------------------------------------------

#[test]
fn test_api_json_distinguishes_absent_and_empty_rule_lists() {
    let cfg = from_yaml_str("header-rewrite: []\nbody-rewrite: []\nurl-redirect: []\n")
        .expect("empty lists should parse");
    let json = cfg.to_api_json();
    assert_eq!(json["HeaderRules"], serde_json::json!([]));
    assert_eq!(json["BodyRules"], serde_json::json!([]));
    assert_eq!(json["URLRedirectRules"], serde_json::json!([]));

    let cfg = from_yaml_str("header-rewrite: null\n").expect("null list should parse");
    let json = cfg.to_api_json();
    assert!(json["HeaderRules"].is_null());
    assert!(json["BodyRules"].is_null());
    assert!(json["URLRedirectRules"].is_null());

    let cfg = from_yaml_str("").expect("defaults");
    let json = cfg.to_api_json();
    assert!(json["HeaderRules"].is_null());

    let cfg = from_yaml_str("header-rewrite:\n  - type: FINAL\n    action: DIRECT\n")
        .expect("rule list should parse");
    let json = cfg.to_api_json();
    let rules = json["HeaderRules"]
        .as_array()
        .expect("present rules should be an array");
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0]["type"], "FINAL");
}

// ---------------------------------------------------------------------------
// JSON rule-list compatibility with encoding/json (D3)
// ---------------------------------------------------------------------------

#[test]
fn test_json_rule_list_matches_go_encoding_json() {
    // Top-level `null` is an empty list, not an error.
    assert!(parse_rule_list_json("null").expect("null list").is_empty());
    assert!(parse_rule_list_json("[]").expect("empty list").is_empty());

    // Object keys are case-insensitive and accept both spellings.
    for json in [
        r#"[{"TYPE":"FINAL","ACTION":"DIRECT"}]"#,
        r#"[{"type":"FINAL","action":"DIRECT"}]"#,
        r#"[{"Type":"FINAL","Action":"DIRECT"}]"#,
    ] {
        let rules = parse_rule_list_json(json).expect("case-insensitive keys");
        assert_eq!(rules.len(), 1, "{json}");
        assert_eq!(rules[0].rule_type, "FINAL", "{json}");
        assert_eq!(rules[0].action, "DIRECT", "{json}");
    }

    let rules = parse_rule_list_json(
        r#"[{
            "type": "HEADER-KEYWORD",
            "MatchHeader": "User-Agent",
            "match_header": "ignored-duplicate",
            "match-header": "User-Agent",
            "MATCH_VALUE": "Android",
            "action": "REPLACE",
            "Rewrite_Header": "User-Agent",
            "rewrite-value": "FFF",
            "Continue": true
        }]"#,
    )
    .expect("alias keys");
    assert_eq!(rules[0].match_header, "User-Agent");
    assert_eq!(rules[0].match_value, "Android");
    assert_eq!(rules[0].rewrite_header, "User-Agent");
    assert_eq!(rules[0].rewrite_value, "FFF");
    assert!(rules[0].continue_);

    // `null` string/bool fields decode to their zero values.
    let rules = parse_rule_list_json(
        r#"[{"type":"FINAL","action":"DIRECT","match_value":null,
            "match_header":null,"continue":null,"enabled":null}]"#,
    )
    .expect("null fields");
    assert_eq!(rules[0].match_value, "");
    assert_eq!(rules[0].match_header, "");
    assert!(!rules[0].continue_);
    assert_eq!(rules[0].enabled, None);

    // Unknown keys are ignored like encoding/json.
    let rules =
        parse_rule_list_json(r#"[{"type":"FINAL","action":"DIRECT","extra":123}]"#).expect("extra");
    assert_eq!(rules[0].rule_type, "FINAL");

    // Go panics on `[null]`; we return a clear error instead.
    let error = parse_rule_list_json("[null]").expect_err("null element must fail");
    assert!(
        error.to_string().contains("rule must be a JSON object"),
        "{error}"
    );

    // An object where a slice is expected is an error.
    assert!(parse_rule_list_json(r#"{"type":"FINAL"}"#).is_err());
}

#[test]
fn test_yaml_rule_keys_accept_json_spellings() {
    let cfg = from_yaml_str(
        r#"
header-rewrite:
  - Type: FINAL
    Action: DIRECT
    MatchHeader: null
    match_value: null
    Continue: null
    Enabled: null
"#,
    )
    .expect("YAML aliases should parse");
    assert_eq!(cfg.header_rules.len(), 1);
    assert_eq!(cfg.header_rules[0].rule_type, "FINAL");
    assert_eq!(cfg.header_rules[0].match_header, "");
    assert_eq!(cfg.header_rules[0].match_value, "");
    assert!(!cfg.header_rules[0].continue_);
    assert_eq!(cfg.header_rules[0].enabled, None);
}

#[test]
fn test_null_sections_allow_settings_and_dotted_overrides() {
    // Go's Viper result for a null parent section is order-dependent, but its
    // documented precedence is config file < env/flags, so blank sections
    // must not discard explicitly supplied overrides.
    let mut settings = settings_from_yaml(
        "server-mode: HTTP\nbind-address: 127.0.0.1\nport: 8080\ndesync:\nl3-rewrite:\nmitm:\n",
    );
    settings.set_bool("desync.reorder", true);
    settings.set_str("desync.inject-ttl", "7");
    settings.set_i64("l3-rewrite.ttl-value", 128);
    settings.set_bool("mitm.enabled", true);

    let cfg = settings.to_config().expect("null sections + overrides");
    assert!(cfg.desync.reorder);
    assert_eq!(cfg.desync.inject_ttl, 7);
    assert_eq!(cfg.l3_rewrite.ttl_value, 128);
    assert!(cfg.mitm.enabled);

    // Dotted YAML keys through a null parent take the same path.
    let cfg = from_yaml_str(
        "desync:\ndesync.reorder: true\ndesync.inject-ttl: 9\n\
         l3-rewrite:\nl3-rewrite.ttl: true\nmitm:\nmitm.enabled: true\n",
    )
    .expect("dotted keys through null sections");
    assert!(cfg.desync.reorder);
    assert_eq!(cfg.desync.inject_ttl, 9);
    assert!(cfg.l3_rewrite.ttl);
    assert!(cfg.mitm.enabled);

    // A non-null scalar section still blocks the dotted path and remains a
    // mapstructure failure, matching Go.
    assert!(from_yaml_str("desync: 5\ndesync.reorder: true\n").is_err());
    assert!(from_yaml_str("mitm: \"x\"\nmitm.enabled: true\n").is_err());
}

#[test]
fn test_dotenv_codec_matches_gotenv_strict_parse() {
    let mut settings = Settings::new();
    settings
        .merge_str_with_extension(
            "# comment\n\n\
             PORT=\"8080\" # double quoted\n\
             TTL='TRUE' # single quoted values stay literal\n\
             TCP_TIMESTAMP=\"tr\\ue\" # \\u unescapes to u\n\
             export IPID=1\n",
            "env",
        )
        .expect("dotenv should parse");
    let cfg = settings.to_config().expect("dotenv config");
    assert_eq!(cfg.port, 8080);
    assert!(cfg.ttl);
    assert!(cfg.tcp_timestamp);
    assert!(cfg.ipid);

    // The `dotenv` extension is the same codec, and `KEY: VALUE` is accepted.
    let mut settings = Settings::new();
    settings
        .merge_str_with_extension("PORT: 9090\nTCP_INITIAL_WINDOW=\"true\"\n", "dotenv")
        .expect("dotenv extension");
    let cfg = settings.to_config().expect("dotenv config");
    assert_eq!(cfg.port, 9090);
    assert!(cfg.tcp_initial_window);

    // StrictParse rejects hyphenated keys and malformed lines.
    for contents in ["server-mode=HTTP\n", "not a key value pair\n"] {
        let mut settings = Settings::new();
        let error = settings
            .merge_str_with_extension(contents, "env")
            .expect_err("invalid dotenv must fail");
        assert!(matches!(error, ConfigError::Dotenv(_)), "{error:?}");
        assert!(
            error.to_string().contains("doesn't match format"),
            "{error}"
        );
    }

    // Dotenv values are strings, so numeric range validation still runs.
    let mut settings = Settings::new();
    settings
        .merge_str_with_extension("port=99999\n", "env")
        .expect("parse");
    let error = settings.to_config().expect_err("port should be invalid");
    assert!(matches!(error, ConfigError::Validation(_)), "{error:?}");
    assert!(error.to_string().contains("'max' tag"), "{error}");
}
