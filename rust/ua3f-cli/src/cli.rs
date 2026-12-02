//! Command line surface (port of `cmd/root.go` flags) and config assembly.
//!
//! Precedence mirrors the Go implementation: config file, then `UA3F_*`
//! environment variables, then explicitly passed flags.

use std::path::Path;

use clap::Parser;
use ua3f_core::config::{Config, ConfigError, Settings};

pub const APP_VERSION: &str = match option_env!("UA3F_VERSION") {
    Some(version) => version,
    None => "Development",
};

#[derive(Parser, Debug, Clone, Default)]
#[command(
    name = "ua3f",
    about = "Advanced HTTP Rewriting Tool",
    disable_version_flag = true
)]
pub struct Cli {
    /// Config file path
    #[arg(short = 'c', long = "config")]
    pub config: Option<String>,
    /// Server mode: HTTP, SOCKS5, TPROXY, REDIRECT, NFQUEUE
    #[arg(short = 'm', long = "mode")]
    pub mode: Option<String>,
    /// Bind address
    #[arg(short = 'b', long = "bind")]
    pub bind: Option<String>,
    /// Port
    #[arg(short = 'p', long = "port")]
    pub port: Option<u16>,
    /// Log level
    #[arg(short = 'l', long = "log-level")]
    pub log_level: Option<String>,
    /// User-Agent
    #[arg(short = 'f', long = "ua")]
    pub ua: Option<String>,
    /// User-Agent regex
    #[arg(short = 'r', long = "ua-regex")]
    pub ua_regex: Option<String>,
    /// Enable regex partial replace
    #[arg(short = 's', long = "partial")]
    pub partial: bool,
    /// Rewrite mode: GLOBAL, DIRECT, RULE
    #[arg(short = 'x', long = "rewrite-mode")]
    pub rewrite_mode: Option<String>,
    /// api-server listen address (e.g. 127.0.0.1:9000), empty to disable
    #[arg(long = "api-server")]
    pub api_server: Option<String>,
    /// api-server secret for authentication, empty to disable auth
    #[arg(long = "api-server-secret")]
    pub api_server_secret: Option<String>,
    /// Show version
    #[arg(short = 'v', long = "version")]
    pub version: bool,
    /// Generate template config file
    #[arg(short = 'g', long = "generate-config")]
    pub generate_config: bool,
    /// Include LAN routes from proxying
    #[arg(long = "include-lan-routes")]
    pub include_lan_routes: bool,
    /// Header rewrite json rules
    #[arg(long = "header-rewrite")]
    pub header_rewrite: Option<String>,
    /// Body rewrite json rules
    #[arg(long = "body-rewrite")]
    pub body_rewrite: Option<String>,
    /// URL redirect json rules
    #[arg(long = "url-redirect")]
    pub url_redirect: Option<String>,
    /// Set TTL
    #[arg(long = "ttl")]
    pub ttl: bool,
    /// Set IP ID
    #[arg(long = "ipid")]
    pub ipid: bool,
    /// Delete TCP Timestamp
    #[arg(long = "tcpts")]
    pub tcpts: bool,
    /// Set TCP Initial Window
    #[arg(long = "tcpwin")]
    pub tcpwin: bool,
    /// Block QUIC by dropping outbound UDP/443 traffic
    #[arg(long = "block-quic")]
    pub block_quic: bool,
    /// Set TTL (legacy flag, same as --ttl)
    #[arg(long = "l3-rewrite-ttl")]
    pub l3_rewrite_ttl: bool,
    /// Set the target TTL value (1-255)
    #[arg(long = "l3-rewrite-ttl-value")]
    pub l3_rewrite_ttl_value: Option<u8>,
    /// Set IP ID (legacy flag, same as --ipid)
    #[arg(long = "l3-rewrite-ipid")]
    pub l3_rewrite_ipid: bool,
    /// Delete TCP Timestamp (legacy flag, same as --tcpts)
    #[arg(long = "l3-rewrite-tcpts")]
    pub l3_rewrite_tcpts: bool,
    /// Set TCP Initial Window (legacy flag, same as --tcpwin)
    #[arg(long = "l3-rewrite-tcpwin")]
    pub l3_rewrite_tcpwin: bool,
    /// Enable BPF offloading for L3 rewrite (requires kernel support)
    #[arg(long = "l3-rewrite-bpf-offload")]
    pub l3_rewrite_bpf_offload: bool,
    /// Enable desync reorder
    #[arg(long = "desync-reorder")]
    pub desync_reorder: bool,
    /// Desync reorder bytes
    #[arg(long = "desync-reorder-bytes")]
    pub desync_reorder_bytes: Option<u64>,
    /// Desync reorder packets
    #[arg(long = "desync-reorder-packets")]
    pub desync_reorder_packets: Option<u64>,
    /// Enable desync inject
    #[arg(long = "desync-inject")]
    pub desync_inject: bool,
    /// Desync inject TTL
    #[arg(long = "desync-inject-ttl")]
    pub desync_inject_ttl: Option<u8>,
    /// Desync ports
    #[arg(long = "desync-ports")]
    pub desync_ports: Option<String>,
    /// Enable HTTPS MitM
    #[arg(long = "mitm")]
    pub mitm: bool,
    /// MitM hostname list (comma-separated, supports wildcard * and :port suffix)
    #[arg(long = "mitm-hostname")]
    pub mitm_hostname: Option<String>,
    /// Path to MitM CA PKCS#12 file
    #[arg(long = "mitm-ca-p12")]
    pub mitm_ca_p12: Option<String>,
    /// Base64-encoded PKCS#12 data for MitM CA
    #[arg(long = "mitm-ca-p12-base64")]
    pub mitm_ca_p12_base64: Option<String>,
    /// Passphrase for MitM CA PKCS#12 file
    #[arg(long = "mitm-ca-passphrase")]
    pub mitm_ca_passphrase: Option<String>,
    /// Skip server certificate verification in MitM
    #[arg(long = "mitm-insecure-skip-verify")]
    pub mitm_insecure_skip_verify: bool,
    /// Enable BPF offloading (requires kernel support)
    #[arg(long = "bpf-offload")]
    pub bpf_offload: bool,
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
    ("UA3F_MITM_INSECURE_SKIP_VERIFY", "mitm.insecure-skip-verify"),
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
    /// matching Go's `initConfig` (`os.Exit(1)`).
    pub fn settings(&self) -> Result<Settings, ConfigError> {
        let mut settings = Settings::new();
        let config_path = self
            .config
            .clone()
            .or_else(|| std::env::var("UA3F_CONFIG").ok())
            .filter(|path| !path.is_empty());
        if let Some(path) = config_path {
            let contents = std::fs::read_to_string(&path).map_err(|error| ConfigError::Read {
                path: path.clone(),
                reason: error.to_string(),
            })?;
            settings.merge_yaml_str(&contents)?;
        }
        for (env_key, config_key) in ENV_KEYS {
            if let Ok(value) = std::env::var(env_key) {
                settings.set_str(config_key, &value);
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
        if let Some(port) = self.port {
            settings.set_i64("port", i64::from(port));
        }
        if let Some(value) = self.l3_rewrite_ttl_value {
            settings.set_i64("l3-rewrite.ttl-value", i64::from(value));
        }
        if let Some(value) = self.desync_reorder_bytes {
            settings.set_i64("desync.reorder-bytes", value as i64);
        }
        if let Some(value) = self.desync_reorder_packets {
            settings.set_i64("desync.reorder-packets", value as i64);
        }
        if let Some(value) = self.desync_inject_ttl {
            settings.set_i64("desync.inject-ttl", i64::from(value));
        }
        let bools: &[(&str, bool)] = &[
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
            if *value {
                settings.set_bool(key, true);
            }
        }
    }
}

/// `-g`: write the template to `config.yaml` in the current directory.
pub fn generate_template() -> Result<(), ConfigError> {
    ua3f_core::config::generate_template_config_to(true, Path::new("config.yaml"))?;
    println!("Template config file 'config.yaml' generated successfully.");
    Ok(())
}
