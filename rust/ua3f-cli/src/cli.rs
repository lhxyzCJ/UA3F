//! Command line surface (port of `cmd/root.go` flags) and config assembly.
//!
//! Precedence mirrors the Go implementation: config file, then `UA3F_*`
//! environment variables, then explicitly passed flags.

use std::io::Write as _;
use std::path::Path;

use clap::{CommandFactory, Parser, Subcommand, ValueEnum};
use ua3f_core::config::{go_parse_int, go_parse_uint, Config, ConfigError, Settings};
use ua3f_mitm::mitm::Ca;

pub const APP_VERSION: &str = match option_env!("UA3F_VERSION") {
    Some(version) => version,
    None => "Development",
};

/// Subcommands (`ua3f cert ...`), mirroring `cmd/cert.go` plus Cobra's
/// automatically added `completion` command.
#[derive(Subcommand, Debug, Clone)]
pub enum Commands {
    /// Manage MitM CA certificates
    Cert {
        #[command(subcommand)]
        command: Option<CertCommand>,
    },
    /// Generate the autocompletion script for the specified shell
    Completion {
        /// The shell to generate the autocompletion script for
        #[arg(value_enum)]
        shell: Option<CompletionShell>,
    },
}

#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompletionShell {
    Bash,
    Zsh,
    Fish,
    Powershell,
}

#[derive(Subcommand, Debug, Clone)]
pub enum CertCommand {
    /// Generate a new CA certificate and output as base64-encoded PKCS#12
    Generate {
        /// Passphrase for the PKCS#12 file
        #[arg(long, overrides_with = "passphrase")]
        passphrase: Option<String>,
        /// Optional output file path for the PEM certificate
        #[arg(long, overrides_with = "output")]
        output: Option<String>,
        /// Trailing positional arguments (Cobra accepts them for `cert`).
        #[arg(value_name = "ARGS", hide = true)]
        args: Vec<String>,
    },
    /// Export the CA certificate in PEM format from base64-encoded PKCS#12
    Export {
        /// Base64-encoded PKCS#12 data
        #[arg(long = "p12-base64", overrides_with = "p12_base64")]
        p12_base64: Option<String>,
        /// Passphrase for the PKCS#12
        #[arg(long, overrides_with = "passphrase")]
        passphrase: Option<String>,
        /// Optional output file path for the PEM certificate
        #[arg(long, overrides_with = "output")]
        output: Option<String>,
        /// Trailing positional arguments (Cobra accepts them for `cert`).
        #[arg(value_name = "ARGS", hide = true)]
        args: Vec<String>,
    },
}

/// Run a `cert` subcommand (`cmd/cert.go`). Returns the error text Go's
/// `Execute` would print through its `RunE`.
pub fn run_cert_command(command: &CertCommand) -> Result<(), String> {
    match command {
        CertCommand::Generate {
            passphrase, output, ..
        } => {
            let ca = Ca::generate().map_err(|error| format!("failed to generate CA: {error}"))?;
            let p12_base64 = ca
                .encode_p12(passphrase.as_deref().unwrap_or(""))
                .map_err(|error| format!("failed to encode CA as PKCS#12: {error}"))?;
            println!("{p12_base64}");
            if let Some(path) = output_path(output) {
                let pem = ca
                    .cert_pem()
                    .map_err(|error| format!("failed to generate CA: {error}"))?;
                write_pem(path, &pem)?;
                eprintln!("PEM certificate written to {path}");
            }
            Ok(())
        }
        CertCommand::Export {
            p12_base64,
            passphrase,
            output,
            ..
        } => {
            let p12_base64 = p12_base64
                .as_deref()
                .filter(|value| !value.is_empty())
                .ok_or_else(|| "--p12-base64 is required".to_string())?;
            // Go's base64 decoder ignores embedded CR/LF; Rust's STANDARD
            // engine does not, so strip them first (spaces stay invalid).
            let compact: String = p12_base64
                .chars()
                .filter(|ch| *ch != '\r' && *ch != '\n')
                .collect();
            use base64::Engine as _;
            base64::engine::general_purpose::STANDARD
                .decode(&compact)
                .map_err(|error| format!("invalid base64 data: {error}"))?;
            let ca = Ca::decode_p12(&compact, passphrase.as_deref().unwrap_or(""))
                .map_err(|error| format!("failed to decode PKCS#12: {error}"))?;
            let pem = ca
                .cert_pem()
                .map_err(|error| format!("failed to decode PKCS#12: {error}"))?;
            if let Some(path) = output_path(output) {
                write_pem(path, &pem)?;
                eprintln!("PEM certificate written to {path}");
            } else {
                print!("{}", String::from_utf8_lossy(&pem));
            }
            Ok(())
        }
    }
}

/// Go treats an empty `--output` value as "no file".
fn output_path(output: &Option<String>) -> Option<&str> {
    output.as_deref().filter(|value| !value.is_empty())
}

/// Write a PEM file the way `os.WriteFile(..., 0644)` does: the mode is only
/// applied when the file is created, and an existing file keeps its mode.
fn write_pem(path: &str, data: &[u8]) -> Result<(), String> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o644);
    }
    let mut file = options
        .open(path)
        .map_err(|error| format!("failed to write PEM file: {error}"))?;
    file.write_all(data)
        .map_err(|error| format!("failed to write PEM file: {error}"))
}

/// Go's `strconv.ParseBool` spellings, used only for explicit `--flag=value`.
fn parse_go_bool(value: &str) -> Result<bool, String> {
    match value {
        "1" | "t" | "T" | "TRUE" | "true" | "True" => Ok(true),
        "0" | "f" | "F" | "FALSE" | "false" | "False" => Ok(false),
        _ => Err(format!(
            "strconv.ParseBool: parsing \"{value}\": invalid syntax"
        )),
    }
}

/// pflag's `Int` parser (`strconv.ParseInt(s, 0, 64)`).
fn parse_go_int_flag(value: &str) -> Result<i64, String> {
    go_parse_int(value, 64)
        .ok_or_else(|| format!("strconv.ParseInt: parsing \"{value}\": invalid syntax"))
}

/// pflag's `Uint` parser (`strconv.ParseUint(s, 0, 64)`).
fn parse_go_uint64_flag(value: &str) -> Result<u64, String> {
    go_parse_uint(value, 64)
        .ok_or_else(|| format!("strconv.ParseUint: parsing \"{value}\": invalid syntax"))
}

/// pflag accepts the full 64-bit `uint`, but Viper passes a changed flag value
/// to mapstructure as a string and mapstructure enforces the destination
/// width, so `uint32` flags fail during config build in Go. Checking here
/// keeps the failure at parse time and uses mapstructure's message.
fn parse_go_uint32_flag(value: &str) -> Result<u64, String> {
    parse_go_uint_width(value, 32, "uint32")
}

fn parse_go_uint8_flag(value: &str) -> Result<u64, String> {
    parse_go_uint_width(value, 8, "uint8")
}

fn parse_go_uint_width(value: &str, bits: u32, type_name: &str) -> Result<u64, String> {
    match go_parse_uint(value, 64) {
        Some(parsed) => {
            let max = if bits >= 64 {
                u64::MAX
            } else {
                (1u64 << bits) - 1
            };
            if parsed <= max {
                Ok(parsed)
            } else {
                Err(format!(
                    "cannot parse value as '{type_name}': strconv.ParseUint: parsing \"{value}\": value out of range"
                ))
            }
        }
        None => Err(format!(
            "strconv.ParseUint: parsing \"{value}\": invalid syntax"
        )),
    }
}

#[derive(Parser, Debug, Clone, Default)]
#[command(
    name = "ua3f",
    about = "Advanced HTTP Rewriting Tool",
    disable_version_flag = true,
    args_conflicts_with_subcommands = true
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Commands>,
    /// Config file path
    #[arg(short = 'c', long = "config", overrides_with = "config")]
    pub config: Option<String>,
    /// Server mode: HTTP, SOCKS5, TPROXY, REDIRECT, NFQUEUE
    #[arg(short = 'm', long = "mode", overrides_with = "mode")]
    pub mode: Option<String>,
    /// Bind address
    #[arg(short = 'b', long = "bind", overrides_with = "bind")]
    pub bind: Option<String>,
    /// Port
    #[arg(
        short = 'p',
        long = "port",
        allow_hyphen_values = true,
        value_parser = parse_go_int_flag,
        overrides_with = "port"
    )]
    pub port: Option<i64>,
    /// Log level
    #[arg(short = 'l', long = "log-level", overrides_with = "log_level")]
    pub log_level: Option<String>,
    /// User-Agent
    #[arg(short = 'f', long = "ua", overrides_with = "ua")]
    pub ua: Option<String>,
    /// User-Agent regex
    #[arg(short = 'r', long = "ua-regex", overrides_with = "ua_regex")]
    pub ua_regex: Option<String>,
    /// Enable regex partial replace
    #[arg(
        short = 's',
        long = "partial",
        action = clap::ArgAction::Set,
        num_args = 0..=1,
        default_missing_value = "true",
        require_equals = true,
        value_parser = parse_go_bool,
        overrides_with = "partial"
    )]
    pub partial: Option<bool>,
    /// Rewrite mode: GLOBAL, DIRECT, RULE
    #[arg(short = 'x', long = "rewrite-mode", overrides_with = "rewrite_mode")]
    pub rewrite_mode: Option<String>,
    /// api-server listen address (e.g. 127.0.0.1:9000), empty to disable
    #[arg(long = "api-server", overrides_with = "api_server")]
    pub api_server: Option<String>,
    /// api-server secret for authentication, empty to disable auth
    #[arg(long = "api-server-secret", overrides_with = "api_server_secret")]
    pub api_server_secret: Option<String>,
    /// Show version
    #[arg(
        short = 'v',
        long = "version",
        action = clap::ArgAction::Set,
        num_args = 0..=1,
        default_missing_value = "true",
        require_equals = true,
        value_parser = parse_go_bool,
        overrides_with = "version"
    )]
    pub version: Option<bool>,
    /// Generate template config file
    #[arg(
        short = 'g',
        long = "generate-config",
        action = clap::ArgAction::Set,
        num_args = 0..=1,
        default_missing_value = "true",
        require_equals = true,
        value_parser = parse_go_bool,
        overrides_with = "generate_config"
    )]
    pub generate_config: Option<bool>,
    /// Include LAN routes from proxying
    #[arg(
        long = "include-lan-routes",
        action = clap::ArgAction::Set,
        num_args = 0..=1,
        default_missing_value = "true",
        require_equals = true,
        value_parser = parse_go_bool,
        overrides_with = "include_lan_routes"
    )]
    pub include_lan_routes: Option<bool>,
    /// Header rewrite json rules
    #[arg(long = "header-rewrite", overrides_with = "header_rewrite")]
    pub header_rewrite: Option<String>,
    /// Body rewrite json rules
    #[arg(long = "body-rewrite", overrides_with = "body_rewrite")]
    pub body_rewrite: Option<String>,
    /// URL redirect json rules
    #[arg(long = "url-redirect", overrides_with = "url_redirect")]
    pub url_redirect: Option<String>,
    /// Set TTL
    #[arg(
        long = "ttl",
        action = clap::ArgAction::Set,
        num_args = 0..=1,
        default_missing_value = "true",
        require_equals = true,
        value_parser = parse_go_bool,
        overrides_with = "ttl"
    )]
    pub ttl: Option<bool>,
    /// Set IP ID
    #[arg(
        long = "ipid",
        action = clap::ArgAction::Set,
        num_args = 0..=1,
        default_missing_value = "true",
        require_equals = true,
        value_parser = parse_go_bool,
        overrides_with = "ipid"
    )]
    pub ipid: Option<bool>,
    /// Delete TCP Timestamp
    #[arg(
        long = "tcpts",
        action = clap::ArgAction::Set,
        num_args = 0..=1,
        default_missing_value = "true",
        require_equals = true,
        value_parser = parse_go_bool,
        overrides_with = "tcpts"
    )]
    pub tcpts: Option<bool>,
    /// Set TCP Initial Window
    #[arg(
        long = "tcpwin",
        action = clap::ArgAction::Set,
        num_args = 0..=1,
        default_missing_value = "true",
        require_equals = true,
        value_parser = parse_go_bool,
        overrides_with = "tcpwin"
    )]
    pub tcpwin: Option<bool>,
    /// Block QUIC by dropping outbound UDP/443 traffic
    #[arg(
        long = "block-quic",
        action = clap::ArgAction::Set,
        num_args = 0..=1,
        default_missing_value = "true",
        require_equals = true,
        value_parser = parse_go_bool,
        overrides_with = "block_quic"
    )]
    pub block_quic: Option<bool>,
    /// Set TTL (legacy flag, same as --ttl)
    #[arg(
        long = "l3-rewrite-ttl",
        action = clap::ArgAction::Set,
        num_args = 0..=1,
        default_missing_value = "true",
        require_equals = true,
        value_parser = parse_go_bool,
        overrides_with = "l3_rewrite_ttl"
    )]
    pub l3_rewrite_ttl: Option<bool>,
    /// Set the target TTL value (1-255)
    #[arg(
        long = "l3-rewrite-ttl-value",
        allow_hyphen_values = true,
        value_parser = parse_go_uint64_flag,
        overrides_with = "l3_rewrite_ttl_value"
    )]
    pub l3_rewrite_ttl_value: Option<u64>,
    /// Set IP ID (legacy flag, same as --ipid)
    #[arg(
        long = "l3-rewrite-ipid",
        action = clap::ArgAction::Set,
        num_args = 0..=1,
        default_missing_value = "true",
        require_equals = true,
        value_parser = parse_go_bool,
        overrides_with = "l3_rewrite_ipid"
    )]
    pub l3_rewrite_ipid: Option<bool>,
    /// Delete TCP Timestamp (legacy flag, same as --tcpts)
    #[arg(
        long = "l3-rewrite-tcpts",
        action = clap::ArgAction::Set,
        num_args = 0..=1,
        default_missing_value = "true",
        require_equals = true,
        value_parser = parse_go_bool,
        overrides_with = "l3_rewrite_tcpts"
    )]
    pub l3_rewrite_tcpts: Option<bool>,
    /// Set TCP Initial Window (legacy flag, same as --tcpwin)
    #[arg(
        long = "l3-rewrite-tcpwin",
        action = clap::ArgAction::Set,
        num_args = 0..=1,
        default_missing_value = "true",
        require_equals = true,
        value_parser = parse_go_bool,
        overrides_with = "l3_rewrite_tcpwin"
    )]
    pub l3_rewrite_tcpwin: Option<bool>,
    /// Enable BPF offloading for L3 rewrite (requires kernel support)
    #[arg(
        long = "l3-rewrite-bpf-offload",
        action = clap::ArgAction::Set,
        num_args = 0..=1,
        default_missing_value = "true",
        require_equals = true,
        value_parser = parse_go_bool,
        overrides_with = "l3_rewrite_bpf_offload"
    )]
    pub l3_rewrite_bpf_offload: Option<bool>,
    /// Enable desync reorder
    #[arg(
        long = "desync-reorder",
        action = clap::ArgAction::Set,
        num_args = 0..=1,
        default_missing_value = "true",
        require_equals = true,
        value_parser = parse_go_bool,
        overrides_with = "desync_reorder"
    )]
    pub desync_reorder: Option<bool>,
    /// Desync reorder bytes
    #[arg(
        long = "desync-reorder-bytes",
        allow_hyphen_values = true,
        value_parser = parse_go_uint32_flag,
        overrides_with = "desync_reorder_bytes"
    )]
    pub desync_reorder_bytes: Option<u64>,
    /// Desync reorder packets
    #[arg(
        long = "desync-reorder-packets",
        allow_hyphen_values = true,
        value_parser = parse_go_uint32_flag,
        overrides_with = "desync_reorder_packets"
    )]
    pub desync_reorder_packets: Option<u64>,
    /// Enable desync inject
    #[arg(
        long = "desync-inject",
        action = clap::ArgAction::Set,
        num_args = 0..=1,
        default_missing_value = "true",
        require_equals = true,
        value_parser = parse_go_bool,
        overrides_with = "desync_inject"
    )]
    pub desync_inject: Option<bool>,
    /// Desync inject TTL
    #[arg(
        long = "desync-inject-ttl",
        allow_hyphen_values = true,
        value_parser = parse_go_uint8_flag,
        overrides_with = "desync_inject_ttl"
    )]
    pub desync_inject_ttl: Option<u64>,
    /// Desync ports
    #[arg(long = "desync-ports", overrides_with = "desync_ports")]
    pub desync_ports: Option<String>,
    /// Enable HTTPS MitM
    #[arg(
        long = "mitm",
        action = clap::ArgAction::Set,
        num_args = 0..=1,
        default_missing_value = "true",
        require_equals = true,
        value_parser = parse_go_bool,
        overrides_with = "mitm"
    )]
    pub mitm: Option<bool>,
    /// MitM hostname list (comma-separated, supports wildcard * and :port suffix)
    #[arg(long = "mitm-hostname", overrides_with = "mitm_hostname")]
    pub mitm_hostname: Option<String>,
    /// Path to MitM CA PKCS#12 file
    #[arg(long = "mitm-ca-p12", overrides_with = "mitm_ca_p12")]
    pub mitm_ca_p12: Option<String>,
    /// Base64-encoded PKCS#12 data for MitM CA
    #[arg(long = "mitm-ca-p12-base64", overrides_with = "mitm_ca_p12_base64")]
    pub mitm_ca_p12_base64: Option<String>,
    /// Passphrase for MitM CA PKCS#12 file
    #[arg(long = "mitm-ca-passphrase", overrides_with = "mitm_ca_passphrase")]
    pub mitm_ca_passphrase: Option<String>,
    /// Skip server certificate verification in MitM
    #[arg(
        long = "mitm-insecure-skip-verify",
        action = clap::ArgAction::Set,
        num_args = 0..=1,
        default_missing_value = "true",
        require_equals = true,
        value_parser = parse_go_bool,
        overrides_with = "mitm_insecure_skip_verify"
    )]
    pub mitm_insecure_skip_verify: Option<bool>,
    /// Enable BPF offloading (requires kernel support)
    #[arg(
        long = "bpf-offload",
        action = clap::ArgAction::Set,
        num_args = 0..=1,
        default_missing_value = "true",
        require_equals = true,
        value_parser = parse_go_bool,
        overrides_with = "bpf_offload"
    )]
    pub bpf_offload: Option<bool>,
}

/// Every viper key the Go binary reads. `viper.AutomaticEnv` with the
/// `UA3F` prefix and the `-`/`.` → `_` replacer maps each of these to
/// `UA3F_<UPPER_SNAKE>`; the automatic lookup has priority over the explicit
/// `BindEnv` aliases below (checked with the Go binary).
///
/// The list keys (`header-rewrite`, `body-rewrite`, `url-redirect`) are
/// deliberately absent: Go binds their environment spellings to the
/// `*-json` keys only, so `UA3F_HEADER_REWRITE` must not overwrite a YAML
/// list with a JSON string.
const CONFIG_KEYS: &[&str] = &[
    "config",
    "server-mode",
    "bind-address",
    "port",
    "api-server",
    "api-server-secret",
    "log-level",
    "rewrite-mode",
    "user-agent",
    "user-agent-regex",
    "user-agent-partial-replace",
    "include-lan-routes",
    "ttl",
    "ipid",
    "tcp_timestamp",
    "tcp_initial_window",
    "l3-rewrite.bpf-offload",
    "l3-rewrite.ttl",
    "l3-rewrite.ttl-value",
    "l3-rewrite.ipid",
    "l3-rewrite.tcpwin",
    "l3-rewrite.tcpts",
    "l3-rewrite.block-quic",
    "mitm.enabled",
    "mitm.hostname",
    "mitm.ca-p12",
    "mitm.ca-p12-base64",
    "mitm.ca-passphrase",
    "mitm.insecure-skip-verify",
    "desync.desync-ports",
    "desync.reorder-bytes",
    "desync.reorder-packets",
    "desync.reorder",
    "desync.inject",
    "desync.inject-ttl",
    "bpf-offload",
    "header-rewrite-json",
    "body-rewrite-json",
    "url-redirect-json",
];

fn automatic_env_key(key: &str) -> String {
    let mut env = String::from("UA3F_");
    for ch in key.chars() {
        match ch {
            '-' | '.' => env.push('_'),
            other => env.push(other.to_ascii_uppercase()),
        }
    }
    env
}

const ENV_KEYS: &[(&str, &str)] = &[
    ("UA3F_CONFIG", "config"),
    ("UA3F_SERVER_MODE", "server-mode"),
    ("UA3F_BIND_ADDRESS", "bind-address"),
    ("UA3F_PORT", "port"),
    ("UA3F_LOG_LEVEL", "log-level"),
    ("UA3F_REWRITE_MODE", "rewrite-mode"),
    ("UA3F_PAYLOAD_UA", "user-agent"),
    ("UA3F_UA_REGEX", "user-agent-regex"),
    ("UA3F_PARTIAL_REPLACE", "user-agent-partial-replace"),
    ("UA3F_INCLUDE_LAN_ROUTES", "include-lan-routes"),
    ("UA3F_TTL", "ttl"),
    ("UA3F_IPID", "ipid"),
    ("UA3F_TCPTS", "tcp_timestamp"),
    ("UA3F_TCP_INIT_WINDOW", "tcp_initial_window"),
    ("UA3F_L3_REWRITE_BPF_OFFLOAD", "l3-rewrite.bpf-offload"),
    ("UA3F_L3_REWRITE_TTL", "l3-rewrite.ttl"),
    ("UA3F_L3_REWRITE_TTL_VALUE", "l3-rewrite.ttl-value"),
    ("UA3F_L3_REWRITE_IPID", "l3-rewrite.ipid"),
    ("UA3F_L3_REWRITE_TCPTS", "l3-rewrite.tcpts"),
    ("UA3F_L3_REWRITE_TCPWIN", "l3-rewrite.tcpwin"),
    ("UA3F_L3_REWRITE_BLOCK_QUIC", "l3-rewrite.block-quic"),
    ("UA3F_DESYNC_REORDER", "desync.reorder"),
    ("UA3F_DESYNC_REORDER_BYTES", "desync.reorder-bytes"),
    ("UA3F_DESYNC_REORDER_PACKETS", "desync.reorder-packets"),
    ("UA3F_DESYNC_INJECT", "desync.inject"),
    ("UA3F_DESYNC_INJECT_TTL", "desync.inject-ttl"),
    ("UA3F_DESYNC_PORTS", "desync.desync-ports"),
    ("UA3F_MITM_ENABLED", "mitm.enabled"),
    ("UA3F_MITM_HOSTNAME", "mitm.hostname"),
    ("UA3F_MITM_CA_P12", "mitm.ca-p12"),
    ("UA3F_MITM_CA_P12_BASE64", "mitm.ca-p12-base64"),
    ("UA3F_MITM_CA_PASSPHRASE", "mitm.ca-passphrase"),
    (
        "UA3F_MITM_INSECURE_SKIP_VERIFY",
        "mitm.insecure-skip-verify",
    ),
    ("UA3F_BPF_OFFLOAD", "bpf-offload"),
    ("UA3F_API_SERVER", "api-server"),
    ("UA3F_API_SERVER_SECRET", "api-server-secret"),
    ("UA3F_HEADER_REWRITE", "header-rewrite-json"),
    ("UA3F_BODY_REWRITE", "body-rewrite-json"),
    ("UA3F_URL_REDIRECT", "url-redirect-json"),
];

impl Cli {
    /// Read the config file (when `-c` or `UA3F_CONFIG` is given), then
    /// environment, then flags. A configured-but-unreadable file is fatal,
    /// matching Go's `initConfig` (`os.Exit(1)`). This performs no type
    /// conversion or validation, so `-v`, `-g` and `cert` still work with an
    /// invalid config file.
    pub fn settings(&self) -> Result<Settings, ConfigError> {
        let mut settings = Settings::new();
        let config_path = self
            .config
            .clone()
            .or_else(|| std::env::var("UA3F_CONFIG").ok())
            .filter(|path| !path.is_empty());
        if let Some(path) = config_path {
            // Viper dispatches on the file extension (yaml/yml/json/toml).
            settings.merge_file(Path::new(&path))?;
        }
        // Viper's `AllowEmptyEnv` defaults to false: an empty environment
        // value means "unset", so the file/default value is kept. Explicitly
        // passed empty flags stay authoritative via `apply_flags` below.
        for (env_key, config_key) in ENV_KEYS {
            if let Ok(value) = std::env::var(env_key) {
                if !value.is_empty() {
                    settings.set_str(config_key, &value);
                }
            }
        }
        // `viper.AutomaticEnv` is checked before explicit `BindEnv` aliases,
        // so the generic `UA3F_<KEY>` spelling wins when both are set.
        for key in CONFIG_KEYS {
            if *key == "config" {
                continue;
            }
            if let Ok(value) = std::env::var(automatic_env_key(key)) {
                if !value.is_empty() {
                    settings.set_str(key, &value);
                }
            }
        }
        self.apply_flags(&mut settings);
        Ok(settings)
    }

    /// Build the typed configuration.
    pub fn config(&self) -> Result<Config, ConfigError> {
        Config::from_settings(&self.settings()?)
    }

    fn apply_flags(&self, settings: &mut Settings) {
        let mut set_str = |key: &str, value: &Option<String>| {
            if let Some(value) = value {
                settings.set_str(key, value);
            }
        };
        set_str("server-mode", &self.mode);
        set_str("bind-address", &self.bind);
        set_str("log-level", &self.log_level);
        set_str("user-agent", &self.ua);
        set_str("user-agent-regex", &self.ua_regex);
        set_str("rewrite-mode", &self.rewrite_mode);
        set_str("api-server", &self.api_server);
        set_str("api-server-secret", &self.api_server_secret);
        set_str("header-rewrite-json", &self.header_rewrite);
        set_str("body-rewrite-json", &self.body_rewrite);
        set_str("url-redirect-json", &self.url_redirect);
        set_str("desync.desync-ports", &self.desync_ports);
        set_str("mitm.hostname", &self.mitm_hostname);
        set_str("mitm.ca-p12", &self.mitm_ca_p12);
        set_str("mitm.ca-p12-base64", &self.mitm_ca_p12_base64);
        set_str("mitm.ca-passphrase", &self.mitm_ca_passphrase);
        // `port` is a Go `Int` (64-bit) and is range-checked during config
        // validation; keep the full value so clap never rejects it.
        if let Some(port) = self.port {
            settings.set_i64("port", port);
        }
        if let Some(value) = self.l3_rewrite_ttl_value {
            set_u64(settings, "l3-rewrite.ttl-value", value);
        }
        if let Some(value) = self.desync_reorder_bytes {
            set_u64(settings, "desync.reorder-bytes", value);
        }
        if let Some(value) = self.desync_reorder_packets {
            set_u64(settings, "desync.reorder-packets", value);
        }
        if let Some(value) = self.desync_inject_ttl {
            set_u64(settings, "desync.inject-ttl", value);
        }
        let bools: &[(&str, Option<bool>)] = &[
            ("user-agent-partial-replace", self.partial),
            ("include-lan-routes", self.include_lan_routes),
            ("ttl", self.ttl),
            ("ipid", self.ipid),
            ("tcp_timestamp", self.tcpts),
            ("tcp_initial_window", self.tcpwin),
            ("l3-rewrite.ttl", self.l3_rewrite_ttl),
            ("l3-rewrite.ipid", self.l3_rewrite_ipid),
            ("l3-rewrite.tcpts", self.l3_rewrite_tcpts),
            ("l3-rewrite.tcpwin", self.l3_rewrite_tcpwin),
            ("l3-rewrite.bpf-offload", self.l3_rewrite_bpf_offload),
            ("l3-rewrite.block-quic", self.block_quic),
            ("desync.reorder", self.desync_reorder),
            ("desync.inject", self.desync_inject),
            ("mitm.enabled", self.mitm),
            ("mitm.insecure-skip-verify", self.mitm_insecure_skip_verify),
            ("bpf-offload", self.bpf_offload),
        ];
        for (key, value) in bools {
            if let Some(value) = value {
                settings.set_bool(key, *value);
            }
        }
    }
}

/// Store a Go `Uint` (64-bit) into `Settings`. `Settings::set_i64` covers the
/// common range; larger values are stored as decimal strings so the typed
/// loader can perform Go's own conversion/range checks.
fn set_u64(settings: &mut Settings, key: &str, value: u64) {
    match i64::try_from(value) {
        Ok(value) => settings.set_i64(key, value),
        Err(_) => settings.set_str(key, &value.to_string()),
    }
}

/// `ua3f cert` without a subcommand prints the cert help to stdout and exits
/// 0, matching Cobra's command-without-RunE behavior.
pub fn print_cert_help() -> Result<(), String> {
    print_subcommand_help("cert")
}

/// `ua3f completion` without a shell prints the completion help and exits 0,
/// like Cobra's parent completion command.
pub fn print_completion_help() -> Result<(), String> {
    print_subcommand_help("completion")
}

fn print_subcommand_help(name: &str) -> Result<(), String> {
    let mut command = Cli::command();
    let subcommand = command
        .find_subcommand_mut(name)
        .ok_or_else(|| format!("{name} subcommand is not configured"))?;
    subcommand.print_help().map_err(|error| error.to_string())
}

/// Shell completion scripts for `ua3f completion <shell>`. Cobra's scripts
/// are much larger; these cover the command/subcommand surface with working
/// shell-native completion functions.
pub fn completion_script(shell: CompletionShell) -> &'static str {
    match shell {
        CompletionShell::Bash => {
            r#"# bash completion for ua3f
_ua3f() {
    local cur="${COMP_WORDS[COMP_CWORD]}"
    local commands="cert completion help"
    local flags="-c --config -m --mode -b --bind -p --port -l --log-level -f --ua -r --ua-regex -s --partial -x --rewrite-mode --api-server --api-server-secret -v --version -g --generate-config --ttl --ipid --tcpts --tcpwin --block-quic --l3-rewrite-ttl --l3-rewrite-ttl-value --desync-reorder --desync-reorder-bytes --desync-reorder-packets --desync-inject --desync-inject-ttl --desync-ports --mitm --mitm-hostname --mitm-ca-p12 --mitm-ca-p12-base64 --mitm-ca-passphrase --mitm-insecure-skip-verify --bpf-offload"
    if [[ ${COMP_CWORD} -eq 1 ]]; then
        if [[ ${cur} == -* ]]; then
            COMPREPLY=( $(compgen -W "${flags}" -- "${cur}") )
        else
            COMPREPLY=( $(compgen -W "${commands}" -- "${cur}") )
        fi
        return 0
    fi
    case "${COMP_WORDS[1]}" in
        cert)
            if [[ ${COMP_CWORD} -eq 2 ]]; then
                COMPREPLY=( $(compgen -W "generate export" -- "${cur}") )
            elif [[ ${cur} == -* ]]; then
                COMPREPLY=( $(compgen -W "--passphrase --output --p12-base64" -- "${cur}") )
            fi
            ;;
        completion)
            if [[ ${COMP_CWORD} -eq 2 ]]; then
                COMPREPLY=( $(compgen -W "bash zsh fish powershell" -- "${cur}") )
            fi
            ;;
        help)
            if [[ ${COMP_CWORD} -eq 2 ]]; then
                COMPREPLY=( $(compgen -W "${commands}" -- "${cur}") )
            fi
            ;;
    esac
    return 0
}
complete -F _ua3f ua3f
"#
        }
        CompletionShell::Zsh => {
            r#"#compdef ua3f
_ua3f() {
    local -a commands
    commands=(
        'cert:Manage MitM CA certificates'
        'completion:Generate the autocompletion script for the specified shell'
        'help:Print help for a command'
    )
    if (( CURRENT == 2 )); then
        _describe -t commands 'ua3f command' commands
        return
    fi
    case $words[2] in
        cert)
            (( CURRENT == 3 )) && _values 'cert command' generate export
            ;;
        completion)
            (( CURRENT == 3 )) && _values 'shell' bash zsh fish powershell
            ;;
        help)
            (( CURRENT == 3 )) && _values 'command' cert completion help
            ;;
    esac
}
_ua3f "$@"
"#
        }
        CompletionShell::Fish => {
            r#"complete -c ua3f -f
complete -c ua3f -n '__fish_use_subcommand' -a cert -d 'Manage MitM CA certificates'
complete -c ua3f -n '__fish_use_subcommand' -a completion -d 'Generate the autocompletion script for the specified shell'
complete -c ua3f -n '__fish_use_subcommand' -a help -d 'Print help for a command'
complete -c ua3f -n '__fish_seen_subcommand_from cert' -a generate -d 'Generate a new CA certificate'
complete -c ua3f -n '__fish_seen_subcommand_from cert' -a export -d 'Export the CA certificate in PEM format'
complete -c ua3f -n '__fish_seen_subcommand_from completion' -a 'bash zsh fish powershell'
complete -c ua3f -n '__fish_seen_subcommand_from help' -a 'cert completion help'
"#
        }
        CompletionShell::Powershell => {
            r#"Register-ArgumentCompleter -Native -CommandName ua3f -ScriptBlock {
    param($wordToComplete, $commandAst, $cursorPosition)
    $elements = $commandAst.CommandElements
    $commands = @('cert', 'completion', 'help')
    $candidates = if ($elements.Count -le 2) {
        $commands
    } else {
        switch ($elements[1].Value) {
            'cert' { @('generate', 'export') }
            'completion' { @('bash', 'zsh', 'fish', 'powershell') }
            'help' { $commands }
            default { @() }
        }
    }
    $candidates | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
        [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
    }
}
"#
        }
    }
}

/// `-g`: write the template to `config.yaml` in the current directory.
pub fn generate_template() -> Result<(), ConfigError> {
    ua3f_core::config::generate_template_config_to(true, Path::new("config.yaml"))?;
    println!("Template config file 'config.yaml' generated successfully.");
    Ok(())
}
