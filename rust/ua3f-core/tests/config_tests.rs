//! Port of `internal/config/config_test.go`.

use ua3f_core::config::{
    from_yaml_str, generate_template_config_to, ConfigError, RewriteMode, ServerMode,
    Settings, DEFAULT_TTL,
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
