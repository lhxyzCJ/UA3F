//! CLI parsing and config-precedence tests (port of `cmd/root_test.go`).

use std::process::Command;
use std::sync::{Mutex, MutexGuard};

use clap::Parser;
use ua3f_cli::cli::{CertCommand, Cli, Commands, APP_VERSION};
use ua3f_core::config::ConfigError;

/// Serializes tests that mutate process-global environment variables.
static ENV_LOCK: Mutex<()> = Mutex::new(());

fn env_lock() -> MutexGuard<'static, ()> {
    ENV_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Sets an environment variable and restores the previous value on drop.
struct EnvGuard {
    key: &'static str,
    previous: Option<String>,
}

impl EnvGuard {
    fn set(key: &'static str, value: &str) -> Self {
        let previous = std::env::var(key).ok();
        std::env::set_var(key, value);
        Self { key, previous }
    }
}

impl Drop for EnvGuard {
    fn drop(&mut self) {
        match &self.previous {
            Some(value) => std::env::set_var(self.key, value),
            None => std::env::remove_var(self.key),
        }
    }
}

/// The release binary, with the parent test process's environment removed so
/// tests that mutate `UA3F_*` in-process cannot perturb subprocess checks.
fn ua3f_command() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_ua3f"));
    command.env_clear();
    command
}

fn stderr(output: &std::process::Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn stdout(output: &std::process::Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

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
    assert_eq!(cli.l3_rewrite_ttl_value.as_deref(), Some("42"));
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
    let _lock = env_lock();
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("config.yaml");
    std::fs::write(&path, "port: 1111\nserver-mode: HTTP\n").expect("write config");

    let cli = Cli::try_parse_from(["ua3f", "-c", path.to_str().expect("path")]).expect("parse");
    assert_eq!(cli.config().expect("config").port, 1111);

    let _port_env = EnvGuard::set("UA3F_PORT", "2222");
    let cfg = cli.config().expect("config");
    assert_eq!(cfg.port, 2222);

    let cli = Cli::try_parse_from(["ua3f", "-c", path.to_str().expect("path"), "-p", "3333"])
        .expect("parse");
    let cfg = cli.config().expect("config");
    assert_eq!(cfg.port, 3333);
    drop(_port_env);

    // viper.AutomaticEnv: generic UA3F_<KEY> spelling works for every key
    // and wins over the explicit backward-compatible alias.
    let _generic_ua = EnvGuard::set("UA3F_USER_AGENT", "GenericUA");
    let _alias_ua = EnvGuard::set("UA3F_PAYLOAD_UA", "AliasUA");
    let _ttl_value = EnvGuard::set("UA3F_L3_REWRITE_TTL_VALUE", "42");
    let cfg = Cli::try_parse_from(["ua3f"])
        .expect("parse")
        .config()
        .expect("config");
    assert_eq!(cfg.user_agent, "GenericUA");
    assert_eq!(cfg.l3_rewrite.ttl_value, 42);

    let env_path = dir.path().join("env-config.yaml");
    std::fs::write(&env_path, "server-mode: HTTP\nport: 4444\n").expect("write config");
    let _config_env = EnvGuard::set("UA3F_CONFIG", env_path.to_str().expect("path"));
    let cfg = Cli::try_parse_from(["ua3f"])
        .expect("parse")
        .config()
        .expect("config");
    assert_eq!(cfg.port, 4444);
    assert_eq!(cfg.server_mode, ua3f_core::config::ServerMode::Http);
}

#[test]
fn empty_environment_values_are_ignored_like_viper() {
    let _lock = env_lock();
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("config.yaml");
    std::fs::write(&path, "port: 2222\napi-server: \"127.0.0.1:9000\"\n").expect("write config");

    // This is what openwrt/files/ua3f.init exports when the corresponding
    // feature is disabled: empty values must not override the YAML values or
    // the built-in defaults.
    let _port = EnvGuard::set("UA3F_PORT", "");
    let _reorder_bytes = EnvGuard::set("UA3F_DESYNC_REORDER_BYTES", "");
    let _reorder_packets = EnvGuard::set("UA3F_DESYNC_REORDER_PACKETS", "");
    let _inject_ttl = EnvGuard::set("UA3F_DESYNC_INJECT_TTL", "");
    let _l3_ttl = EnvGuard::set("UA3F_L3_REWRITE_TTL", "");
    let _api_server = EnvGuard::set("UA3F_API_SERVER", "");
    let _mitm_passphrase = EnvGuard::set("UA3F_MITM_CA_PASSPHRASE", "");

    let cfg = Cli::try_parse_from(["ua3f", "-c", path.to_str().expect("path")])
        .expect("parse")
        .config()
        .expect("config");
    assert_eq!(cfg.port, 2222);
    assert_eq!(cfg.api_server, "127.0.0.1:9000");
    assert_eq!(cfg.desync.reorder_bytes, 1500);
    assert_eq!(cfg.desync.reorder_packets, 8);
    assert_eq!(cfg.desync.inject_ttl, 3);
    assert!(!cfg.l3_rewrite.ttl);
}

#[test]
fn empty_environment_values_keep_builtin_defaults() {
    let _lock = env_lock();
    let _port = EnvGuard::set("UA3F_PORT", "");
    let _reorder_bytes = EnvGuard::set("UA3F_DESYNC_REORDER_BYTES", "");
    let _reorder_packets = EnvGuard::set("UA3F_DESYNC_REORDER_PACKETS", "");
    let _inject_ttl = EnvGuard::set("UA3F_DESYNC_INJECT_TTL", "");
    let _inject = EnvGuard::set("UA3F_DESYNC_INJECT", "");

    let cfg = Cli::try_parse_from(["ua3f"])
        .expect("parse")
        .config()
        .expect("config");
    assert_eq!(cfg.port, 1080);
    assert_eq!(cfg.desync.reorder_bytes, 1500);
    assert_eq!(cfg.desync.reorder_packets, 8);
    assert_eq!(cfg.desync.inject_ttl, 3);
    assert!(!cfg.desync.inject);
}

#[test]
fn rewrite_env_json_works_without_yaml_lists() {
    let _lock = env_lock();
    let rule = r#"[{"type":"FINAL","action":"DIRECT"}]"#;
    let _header = EnvGuard::set("UA3F_HEADER_REWRITE", rule);
    let _body = EnvGuard::set("UA3F_BODY_REWRITE", rule);
    let _url = EnvGuard::set("UA3F_URL_REDIRECT", rule);

    let cfg = Cli::try_parse_from(["ua3f"])
        .expect("parse")
        .config()
        .expect("config");
    assert_eq!(cfg.header_rules_json, rule);
    assert_eq!(cfg.body_rules_json, rule);
    assert_eq!(cfg.url_redirect_json, rule);
    assert!(cfg.header_rules.is_empty());
    assert!(cfg.body_rules.is_empty());
    assert!(cfg.url_redirect_rules.is_empty());
}

#[test]
fn repeated_options_use_the_last_value() {
    let cli = Cli::try_parse_from([
        "ua3f", "-p", "18140", "-p", "18141", "-l", "info", "-l", "debug", "-f", "X", "-f", "Y",
        "-c", "a", "-c", "b", "-v", "-v",
    ])
    .expect("parse");
    assert_eq!(cli.port, Some(18141));
    assert_eq!(cli.log_level.as_deref(), Some("debug"));
    assert_eq!(cli.ua.as_deref(), Some("Y"));
    assert_eq!(cli.config.as_deref(), Some("b"));
    assert_eq!(cli.version, Some(true));
}

#[test]
fn numeric_flags_use_go_base_zero_parsing() {
    // pflag uses strconv.ParseInt/ParseUint with base 0: a leading zero is
    // legacy octal, and 0x/0b/0o prefixes and `_` separators are accepted.
    for (argument, expected) in [
        ("010", 8),
        ("0x1F90", 8080),
        ("0X1f90", 8080),
        ("1_000", 1000),
        ("0b1010", 10),
        ("0o10", 8),
    ] {
        let cli = Cli::try_parse_from(["ua3f", "-p", argument]).expect("parse");
        assert_eq!(cli.port, Some(expected), "-p {argument}");
    }

    let cli = Cli::try_parse_from([
        "ua3f",
        "--l3-rewrite-ttl-value",
        "0x40",
        "--desync-reorder-bytes",
        "0x1_000",
        "--desync-reorder-packets",
        "0b1000",
        "--desync-inject-ttl",
        "0o7",
    ])
    .expect("parse");
    assert_eq!(cli.l3_rewrite_ttl_value.as_deref(), Some("0x40"));
    assert_eq!(cli.desync_reorder_bytes.as_deref(), Some("0x1_000"));
    assert_eq!(cli.desync_reorder_packets.as_deref(), Some("0b1000"));
    assert_eq!(cli.desync_inject_ttl.as_deref(), Some("0o7"));

    // The same base-0 rules apply to unsigned flags (`010` is octal).
    let cli = Cli::try_parse_from([
        "ua3f",
        "--desync-reorder-bytes",
        "010",
        "--desync-reorder-packets",
        "1_000",
    ])
    .expect("parse");
    // Rust keeps the flag's original text and config decoding applies base-0;
    // Go's pflag String() is canonical decimal, which decodes to the same
    // number for every accepted spelling.
    assert_eq!(cli.desync_reorder_bytes.as_deref(), Some("010"));
    assert_eq!(cli.desync_reorder_packets.as_deref(), Some("1_000"));

    // Go's `Int`/pflag accepts negative values (and rejects them later during
    // validation).
    let cli = Cli::try_parse_from(["ua3f", "-p", "-1"]).expect("parse");
    assert_eq!(cli.port, Some(-1));
}

#[test]
fn numeric_flags_reject_invalid_octal_at_parse_time_and_width_at_config_time() {
    // `08080` and `09` are invalid base-0 octal, matching Go's
    // `strconv.ParseInt: parsing "...": invalid syntax`.
    for argument in ["08080", "09"] {
        let error = Cli::try_parse_from(["ua3f", "-p", argument])
            .expect_err("invalid octal must fail")
            .to_string();
        assert!(error.contains("invalid syntax"), "-p {argument}: {error}");
    }

    // Go's pflag accepts 64-bit uints; Viper passes the changed value as a
    // string and mapstructure enforces the destination width during config
    // build, so parsing succeeds and `settings()` fails.
    for (flag, value, type_name) in [
        ("--desync-reorder-bytes", "4294967296", "uint32"),
        ("--desync-reorder-packets", "4294967297", "uint32"),
        ("--desync-inject-ttl", "256", "uint8"),
    ] {
        let cli = Cli::try_parse_from(["ua3f", flag, value]).expect("pflag parse");
        let error = cli
            .config()
            .expect_err("width is checked while building config");
        assert!(
            error.to_string().contains(type_name),
            "{flag} {value}: {error}"
        );
    }

    // Destination-width upper bounds are accepted by both stages.
    let cli = Cli::try_parse_from([
        "ua3f",
        "--desync-reorder-bytes",
        "4294967295",
        "--desync-inject-ttl",
        "255",
    ])
    .expect("parse");
    assert_eq!(cli.desync_reorder_bytes.as_deref(), Some("4294967295"));
    assert_eq!(cli.desync_inject_ttl.as_deref(), Some("255"));
    cli.config().expect("upper bounds are valid");
}

#[test]
fn numeric_ranges_are_checked_by_the_config_loader() {
    let _lock = env_lock();
    for args in [
        vec!["ua3f", "-p", "65536"],
        vec!["ua3f", "-p", "-1"],
        vec!["ua3f", "--l3-rewrite-ttl-value", "256"],
    ] {
        let cli = Cli::try_parse_from(args).expect("parse");
        assert!(
            cli.config().is_err(),
            "config should reject out-of-range values"
        );
    }
}

#[test]
fn go_bool_spellings_are_accepted_after_equals() {
    for value in ["1", "t", "T", "TRUE", "true", "True"] {
        let arg = format!("--version={value}");
        let cli = Cli::try_parse_from(["ua3f", arg.as_str()]).expect("parse");
        assert_eq!(cli.version, Some(true), "--version={value}");
    }
    for value in ["0", "f", "F", "FALSE", "false", "False"] {
        let arg = format!("--version={value}");
        let cli = Cli::try_parse_from(["ua3f", arg.as_str()]).expect("parse");
        assert_eq!(cli.version, Some(false), "--version={value}");
    }
}

#[test]
fn bool_flags_require_equals_for_explicit_values() {
    // Cobra's bool flag does not consume a separate argument; `--ttl false`
    // leaves `false` as a positional (and therefore a parse error here).
    assert!(Cli::try_parse_from(["ua3f", "--ttl", "false"]).is_err());
    assert!(Cli::try_parse_from(["ua3f", "--ttl", "1"]).is_err());

    let cli = Cli::try_parse_from(["ua3f", "--ttl=false"]).expect("parse");
    assert_eq!(cli.ttl, Some(false));
    let cli = Cli::try_parse_from(["ua3f", "--ttl=1"]).expect("parse");
    assert_eq!(cli.ttl, Some(true));

    // Go's strconv.ParseBool rejects other spellings.
    assert!(Cli::try_parse_from(["ua3f", "--ttl=yes"]).is_err());
}

#[test]
fn combined_short_bool_flags_parse_as_separate_flags() {
    let cli = Cli::try_parse_from(["ua3f", "-vg"]).expect("parse");
    assert_eq!(cli.version, Some(true));
    assert_eq!(cli.generate_config, Some(true));
}

#[test]
fn cert_without_subcommand_is_optional() {
    let cli = Cli::try_parse_from(["ua3f", "cert"]).expect("parse");
    match cli.command {
        Some(Commands::Cert { command: None }) => {}
        other => panic!("unexpected command: {other:?}"),
    }
}

#[test]
fn cert_subcommands_accept_trailing_positionals() {
    let cli = Cli::try_parse_from(["ua3f", "cert", "generate", "extra", "--output", "out.pem"])
        .expect("parse");
    match cli.command {
        Some(Commands::Cert {
            command: Some(CertCommand::Generate { output, args, .. }),
        }) => {
            assert_eq!(output.as_deref(), Some("out.pem"));
            assert_eq!(args, ["extra"]);
        }
        other => panic!("unexpected command: {other:?}"),
    }
}

#[test]
fn unreadable_config_file_is_an_error() {
    let _lock = env_lock();
    let cli = Cli::try_parse_from(["ua3f", "-c", "/definitely/not/here.yaml"]).expect("parse");
    let error = cli.config().expect_err("unreadable config must fail");
    assert!(matches!(error, ConfigError::Read { .. }), "{error:?}");
}

#[test]
fn version_ignores_invalid_typed_config() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("bad.yaml");
    std::fs::write(&path, "port: 0\n").expect("write config");

    let output = ua3f_command()
        .args(["-v", "-c"])
        .arg(&path)
        .output()
        .expect("run ua3f");
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(stdout(&output), format!("UA3F version {APP_VERSION}\n"));

    // Out-of-range/negative numeric flags are accepted by clap (Go's Int/Uint
    // widths) and must not be validated before `-v` runs, including the
    // uint32/uint8 flags whose width is enforced only during config build.
    for args in [
        vec!["-p", "-1", "-v"],
        vec!["-p", "65536", "-v"],
        vec!["--l3-rewrite-ttl-value", "256", "-v"],
        vec!["--desync-reorder-bytes", "4294967296", "-v"],
        vec!["--desync-inject-ttl", "256", "-v"],
    ] {
        let output = ua3f_command().args(args).output().expect("run ua3f");
        assert!(output.status.success(), "{}", stderr(&output));
        assert_eq!(stdout(&output), format!("UA3F version {APP_VERSION}\n"));
    }
}

#[test]
fn generated_config_ignores_invalid_typed_config() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("bad.yaml");
    std::fs::write(&path, "port: 0\n").expect("write config");

    let output = ua3f_command()
        .current_dir(dir.path())
        .args(["-g", "-c"])
        .arg(&path)
        .output()
        .expect("run ua3f");
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(dir.path().join("config.yaml").is_file());
}

#[test]
fn version_still_fails_for_invalid_yaml() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("bad.yaml");
    std::fs::write(&path, "port: [unterminated\n").expect("write config");

    let output = ua3f_command()
        .args(["-v", "-c"])
        .arg(&path)
        .output()
        .expect("run ua3f");
    assert_eq!(output.status.code(), Some(1));
    assert!(stderr(&output).contains("ua3f:"), "{}", stderr(&output));
}

#[test]
fn cert_without_subcommand_prints_help_to_stdout() {
    let output = ua3f_command().arg("cert").output().expect("run ua3f");
    assert!(output.status.success(), "{}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("Manage MitM CA certificates"), "{text}");
    assert!(text.contains("Usage:"), "{text}");
}

#[test]
fn bare_cert_and_completion_help_ignore_missing_config() {
    for args in [vec!["cert"], vec!["completion"]] {
        let output = ua3f_command()
            .env("UA3F_CONFIG", "/definitely/not/here.yaml")
            .args(&args)
            .output()
            .expect("run ua3f");
        assert!(output.status.success(), "{args:?}: {}", stderr(&output));
        assert!(
            stdout(&output).contains("Usage:"),
            "{args:?}: {}",
            stdout(&output)
        );
    }

    // A runnable subcommand still merges the config file first.
    let output = ua3f_command()
        .env("UA3F_CONFIG", "/definitely/not/here.yaml")
        .args(["cert", "generate"])
        .output()
        .expect("run ua3f");
    assert_eq!(output.status.code(), Some(1), "{}", stdout(&output));
    assert!(stderr(&output).contains("ua3f:"), "{}", stderr(&output));
}

#[test]
fn cert_generate_ignores_config_and_accepts_empty_output() {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = dir.path().join("bad.yaml");
    std::fs::write(&config, "port: 0\n").expect("write config");

    let output = ua3f_command()
        .current_dir(dir.path())
        .env("UA3F_PORT", "0")
        .env("UA3F_CONFIG", &config)
        .args(["cert", "generate", "extra", "--output", ""])
        .output()
        .expect("run ua3f");
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(!stdout(&output).trim().is_empty());
    assert!(!stderr(&output).contains("PEM certificate written"));
}

#[test]
fn cert_export_accepts_crlf_base64_and_empty_output() {
    let generated = ua3f_command()
        .args(["cert", "generate"])
        .output()
        .expect("run ua3f");
    assert!(generated.status.success(), "{}", stderr(&generated));
    let base64 = stdout(&generated).trim().to_string();
    assert!(!base64.is_empty());

    // Go's base64.StdEncoding ignores CR/LF; wrap the payload at 64 columns.
    let wrapped = base64
        .as_bytes()
        .chunks(64)
        .map(|chunk| std::str::from_utf8(chunk).expect("ascii"))
        .collect::<Vec<_>>()
        .join("\r\n");

    let exported = ua3f_command()
        .args(["cert", "export", "--p12-base64"])
        .arg(&wrapped)
        .args(["--output", ""])
        .output()
        .expect("run ua3f");
    assert!(exported.status.success(), "{}", stderr(&exported));
    assert!(stdout(&exported).contains("-----BEGIN CERTIFICATE-----"));
    assert!(!stderr(&exported).contains("PEM certificate written"));
}

#[test]
fn parse_errors_exit_one_with_go_style_prefix() {
    let output = ua3f_command()
        .arg("--definitely-not-a-flag")
        .output()
        .expect("run ua3f");
    assert_eq!(output.status.code(), Some(1));
    assert!(
        stderr(&output).starts_with("Error: "),
        "{}",
        stderr(&output)
    );
}

#[test]
fn help_still_exits_zero() {
    let output = ua3f_command().arg("--help").output().expect("run ua3f");
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(stdout(&output).contains("Usage:"));
}

#[test]
fn empty_yaml_sections_keep_environment_and_flag_overrides() {
    let _lock = env_lock();
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("config.yaml");
    // Empty sections are YAML nulls. Viper's AllSettings is order-dependent
    // here (Go applies the overrides only sometimes); the documented
    // precedence says file < env < flag, so Rust always applies them.
    std::fs::write(
        &path,
        "server-mode: HTTP\nbind-address: 127.0.0.1\nport: 8080\ndesync:\nl3-rewrite:\nmitm:\n",
    )
    .expect("write config");

    let _reorder = EnvGuard::set("UA3F_DESYNC_REORDER", "true");
    let _inject_ttl = EnvGuard::set("UA3F_DESYNC_INJECT_TTL", "7");
    let cli = Cli::try_parse_from([
        "ua3f",
        "-c",
        path.to_str().expect("path"),
        "--l3-rewrite-ttl",
        "--l3-rewrite-ttl-value",
        "128",
        "--mitm",
    ])
    .expect("parse");

    let cfg = cli.config().expect("null sections must accept overrides");
    assert!(cfg.desync.reorder);
    assert_eq!(cfg.desync.inject_ttl, 7);
    assert!(cfg.l3_rewrite.ttl);
    assert_eq!(cfg.l3_rewrite.ttl_value, 128);
    assert!(cfg.mitm.enabled);
}

#[test]
fn dotenv_config_files_reach_validation_and_reject_hyphenated_keys() {
    let _lock = env_lock();
    let dir = tempfile::tempdir().expect("tempdir");

    for extension in ["env", "dotenv"] {
        let path = dir.path().join(format!("config.{extension}"));
        std::fs::write(&path, "port=99999\n").expect("write config");
        let cli = Cli::try_parse_from(["ua3f", "-c", path.to_str().expect("path")]).expect("parse");
        let error = cli.config().expect_err("99999 must fail validation");
        assert!(matches!(error, ConfigError::Validation(_)), "{error:?}");
        assert!(error.to_string().contains("'max' tag"), "{error}");
    }

    // gotenv.StrictParse only accepts `[\w.]+` keys, so Viper rejects the
    // hyphenated YAML-style spelling before the config is built.
    let path = dir.path().join("bad.env");
    std::fs::write(&path, "server-mode=HTTP\n").expect("write config");
    let cli = Cli::try_parse_from(["ua3f", "-c", path.to_str().expect("path")]).expect("parse");
    let error = cli.config().expect_err("hyphenated dotenv key must fail");
    assert!(matches!(error, ConfigError::Dotenv(_)), "{error:?}");
    assert!(
        error.to_string().contains("doesn't match format"),
        "{error}"
    );
}

#[test]
fn completion_command_prints_scripts_and_supports_help() {
    for (shell, needle) in [
        ("bash", "_ua3f"),
        ("zsh", "#compdef ua3f"),
        ("fish", "complete -c ua3f"),
        ("powershell", "Register-ArgumentCompleter"),
    ] {
        let output = ua3f_command()
            .args(["completion", shell])
            .output()
            .expect("run ua3f");
        assert!(output.status.success(), "{shell}: {}", stderr(&output));
        assert!(
            stdout(&output).contains(needle),
            "{shell}: {}",
            stdout(&output)
        );
    }

    let output = ua3f_command()
        .args(["completion", "--help"])
        .output()
        .expect("run ua3f");
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(stdout(&output).contains("Usage:"), "{}", stdout(&output));

    let output = ua3f_command()
        .args(["help", "completion"])
        .output()
        .expect("run ua3f");
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(
        stdout(&output).contains("completion"),
        "{}",
        stdout(&output)
    );

    let output = ua3f_command().arg("completion").output().expect("run ua3f");
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(stdout(&output).contains("Usage:"), "{}", stdout(&output));
}

#[test]
fn root_flags_conflict_with_subcommands_like_cobra() {
    for args in [
        vec!["-p", "1234", "cert", "generate"],
        vec!["-c", "/missing", "cert", "generate"],
        vec!["-v", "cert"],
    ] {
        let output = ua3f_command().args(&args).output().expect("run ua3f");
        assert_eq!(
            output.status.code(),
            Some(1),
            "{args:?}: {}",
            stderr(&output)
        );
        assert!(
            stderr(&output).starts_with("Error: "),
            "{args:?}: {}",
            stderr(&output)
        );
    }

    let output = ua3f_command().arg("-v").output().expect("run ua3f");
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(stdout(&output), format!("UA3F version {APP_VERSION}\n"));

    let output = ua3f_command()
        .args(["cert", "generate"])
        .output()
        .expect("run ua3f");
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(!stdout(&output).trim().is_empty());
}

#[test]
fn config_file_format_is_dispatched_by_extension() {
    let _lock = env_lock();
    let dir = tempfile::tempdir().expect("tempdir");

    let json = dir.path().join("config.json");
    std::fs::write(
        &json,
        r#"{"Port": 3333, "server-mode": "HTTP", "header-rewrite": []}"#,
    )
    .expect("write json");
    let cli = Cli::try_parse_from(["ua3f", "-c", json.to_str().expect("path")]).expect("parse");
    let cfg = cli.config().expect("json config");
    assert_eq!(cfg.port, 3333);
    assert_eq!(cfg.server_mode, ua3f_core::config::ServerMode::Http);

    let toml = dir.path().join("config.toml");
    std::fs::write(&toml, "port = 4444\nserver-mode = \"SOCKS5\"\n").expect("write toml");
    let cli = Cli::try_parse_from(["ua3f", "-c", toml.to_str().expect("path")]).expect("parse");
    let cfg = cli.config().expect("toml config");
    assert_eq!(cfg.port, 4444);
    assert_eq!(cfg.server_mode, ua3f_core::config::ServerMode::Socks5);

    let unknown = dir.path().join("config.ini");
    std::fs::write(&unknown, "port=1\n").expect("write ini");
    let cli = Cli::try_parse_from(["ua3f", "-c", unknown.to_str().expect("path")]).expect("parse");
    assert!(matches!(
        cli.config(),
        Err(ConfigError::UnsupportedType(extension)) if extension == "ini"
    ));
}
