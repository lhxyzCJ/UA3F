//! CLI parsing and config-precedence tests (port of `cmd/root_test.go`).

use clap::Parser;
use ua3f_cli::cli::Cli;
use ua3f_core::config::ConfigError;

#[test]
fn parses_the_go_flag_surface() {
    let cli = Cli::try_parse_from([
        "ua3f",
        "-c",
        "config.yaml",
        "-m",
        "HTTP",
        "-b",
        "0.0.0.0",
        "-p",
        "8080",
        "-l",
        "debug",
        "-f",
        "MyUA",
        "-r",
        "curl/(\\d+)",
        "--rewrite-mode",
        "RULE",
        "--api-server",
        "127.0.0.1:9090",
        "--api-server-secret",
        "s3cret",
        "--mitm",
        "--mitm-hostname",
        "example.com",
        "--ttl",
        "--l3-rewrite-ttl-value",
        "42",
        "--desync-reorder",
        "--desync-inject",
        "--bpf-offload",
    ])
    .expect("parse");
    assert_eq!(cli.config.as_deref(), Some("config.yaml"));
    assert_eq!(cli.mode.as_deref(), Some("HTTP"));
    assert_eq!(cli.bind.as_deref(), Some("0.0.0.0"));
    assert_eq!(cli.port, Some(8080));
    assert_eq!(cli.log_level.as_deref(), Some("debug"));
    assert_eq!(cli.ua.as_deref(), Some("MyUA"));
    assert_eq!(cli.rewrite_mode.as_deref(), Some("RULE"));
    assert_eq!(cli.api_server.as_deref(), Some("127.0.0.1:9090"));
    assert_eq!(cli.mitm, Some(true));
    assert_eq!(cli.l3_rewrite_ttl_value, Some(42));
    assert_eq!(cli.desync_reorder, Some(true));
    assert_eq!(cli.desync_inject, Some(true));
    assert_eq!(cli.bpf_offload, Some(true));
}

#[test]
fn bool_flags_accept_explicit_false_like_cobra() {
    // Cobra allows `--flag=false`; clap needs `Option<bool>` + Set action.
    let cli = Cli::try_parse_from([
        "ua3f",
        "--mitm=false",
        "--bpf-offload=false",
        "--partial=false",
        "--ttl",
    ])
    .expect("parse");
    assert_eq!(cli.mitm, Some(false));
    assert_eq!(cli.bpf_offload, Some(false));
    assert_eq!(cli.partial, Some(false));
    assert_eq!(cli.ttl, Some(true));
}

#[test]
fn config_precedence_is_file_then_env_then_flag() {
    // NOTE: this test mutates process-global env vars; the other env test is
    // merged here so parallel tests cannot race.
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("config.yaml");
    std::fs::write(&path, "port: 1111\nserver-mode: HTTP\n").expect("write config");

    let cli = Cli::try_parse_from(["ua3f", "-c", path.to_str().expect("path")]).expect("parse");
    assert_eq!(cli.config().expect("config").port, 1111);

    std::env::set_var("UA3F_PORT", "2222");
    let cfg = cli.config().expect("config");
    assert_eq!(cfg.port, 2222);

    let cli = Cli::try_parse_from([
        "ua3f",
        "-c",
        path.to_str().expect("path"),
        "-p",
        "3333",
    ])
    .expect("parse");
    let cfg = cli.config().expect("config");
    assert_eq!(cfg.port, 3333);
    std::env::remove_var("UA3F_PORT");

    // viper.AutomaticEnv: generic UA3F_<KEY> spelling works for every key
    // and wins over the explicit backward-compatible alias.
    std::env::set_var("UA3F_USER_AGENT", "GenericUA");
    std::env::set_var("UA3F_PAYLOAD_UA", "AliasUA");
    std::env::set_var("UA3F_L3_REWRITE_TTL_VALUE", "42");
    let cfg = Cli::try_parse_from(["ua3f"]).expect("parse").config().expect("config");
    assert_eq!(cfg.user_agent, "GenericUA");
    assert_eq!(cfg.l3_rewrite.ttl_value, 42);
    std::env::remove_var("UA3F_USER_AGENT");
    std::env::remove_var("UA3F_PAYLOAD_UA");
    std::env::remove_var("UA3F_L3_REWRITE_TTL_VALUE");

    let env_path = dir.path().join("env-config.yaml");
    std::fs::write(&env_path, "server-mode: HTTP\nport: 4444\n").expect("write config");
    std::env::set_var("UA3F_CONFIG", env_path.to_str().expect("path"));
    let cli = Cli::try_parse_from(["ua3f"]).expect("parse");
    let cfg = cli.config().expect("config");
    std::env::remove_var("UA3F_CONFIG");
    assert_eq!(cfg.port, 4444);
    assert_eq!(cfg.server_mode, ua3f_core::config::ServerMode::Http);
}

#[test]
fn unreadable_config_file_is_an_error() {
    let cli = Cli::try_parse_from(["ua3f", "-c", "/definitely/not/here.yaml"]).expect("parse");
    let error = cli.config().expect_err("unreadable config must fail");
    assert!(matches!(error, ConfigError::Read { .. }), "{error:?}");
}
