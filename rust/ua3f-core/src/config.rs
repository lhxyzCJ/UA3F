//! Configuration model and loader.
//!
//! This mirrors `internal/config/config.go` of the Go implementation:
//!
//! * the same YAML keys, defaults, normalization and legacy aliases;
//! * viper-style precedence — defaults < config file < environment < CLI flags —
//!   with callers feeding the non-default layers through [`Settings`];
//! * mapstructure's weak typing for scalar values (a quoted number is a number,
//!   a number is a string, ...);
//! * the go-playground/validator rules from the struct tags.
//!
//! The Go code keeps its defaults in `cmd/root.go` (`viper.SetDefault`); they are
//! applied here by [`Config::default`] and every field falls back to it when the
//! merged settings do not mention it.

use serde::{Deserialize, Serialize, Serializer};
use serde_yaml::{Mapping, Value};
use std::fmt;
use std::net::IpAddr;
use std::path::Path;
use thiserror::Error;

/// Default TTL value (mirrors `config.DefaultTTL`).
pub const DEFAULT_TTL: u8 = 64;

/// Errors raised while building a [`Config`].
#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("failed to parse YAML config: {0}")]
    Yaml(String),
    #[error("failed to unmarshal config: {0}")]
    Unmarshal(String),
    #[error("config validation failed: {0}")]
    Validation(String),
    #[error("failed to marshal template config to YAML: {0}")]
    Marshal(String),
    #[error("failed to write template config to file: {0}")]
    Write(String),
    #[error("failed to read config file {path}: {reason}")]
    Read { path: String, reason: String },
}

// ---------------------------------------------------------------------------
// Enums
// ---------------------------------------------------------------------------

/// Server mode (`server-mode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ServerMode {
    Http,
    Socks5,
    Tproxy,
    Redirect,
    Nfqueue,
}

impl ServerMode {
    pub const ALL: [ServerMode; 5] = [
        Self::Http,
        Self::Socks5,
        Self::Tproxy,
        Self::Redirect,
        Self::Nfqueue,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Http => "HTTP",
            Self::Socks5 => "SOCKS5",
            Self::Tproxy => "TPROXY",
            Self::Redirect => "REDIRECT",
            Self::Nfqueue => "NFQUEUE",
        }
    }

    /// Case-insensitive parse; mirrors `strings.ToUpper` + the `oneof` validator.
    pub fn parse(value: &str) -> Option<Self> {
        match value.to_ascii_uppercase().as_str() {
            "HTTP" => Some(Self::Http),
            "SOCKS5" => Some(Self::Socks5),
            "TPROXY" => Some(Self::Tproxy),
            "REDIRECT" => Some(Self::Redirect),
            "NFQUEUE" => Some(Self::Nfqueue),
            _ => None,
        }
    }
}

impl fmt::Display for ServerMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for ServerMode {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

/// Rewrite mode (`rewrite-mode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RewriteMode {
    Global,
    Direct,
    Rule,
}

impl RewriteMode {
    pub const ALL: [RewriteMode; 3] = [Self::Global, Self::Direct, Self::Rule];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Global => "GLOBAL",
            Self::Direct => "DIRECT",
            Self::Rule => "RULE",
        }
    }

    /// Case-insensitive parse; the deprecated `RULES` alias maps to `RULE`.
    pub fn parse(value: &str) -> Option<Self> {
        match value.to_ascii_uppercase().as_str() {
            "GLOBAL" => Some(Self::Global),
            "DIRECT" => Some(Self::Direct),
            "RULE" | "RULES" => Some(Self::Rule),
            _ => None,
        }
    }
}

impl fmt::Display for RewriteMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for RewriteMode {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

// ---------------------------------------------------------------------------
// Rule
// ---------------------------------------------------------------------------

/// One rewrite/redirect rule (`header-rewrite`, `body-rewrite`, `url-redirect`).
///
/// Field order and `omitempty` behavior match the Go struct so the generated
/// template YAML keeps the same shape.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Rule {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,

    #[serde(rename = "type")]
    pub rule_type: String,

    #[serde(
        rename = "match-header",
        alias = "match_header",
        skip_serializing_if = "String::is_empty"
    )]
    pub match_header: String,

    #[serde(
        rename = "match-value",
        alias = "match_value",
        skip_serializing_if = "String::is_empty"
    )]
    pub match_value: String,

    pub action: String,

    #[serde(
        rename = "rewrite-header",
        alias = "rewrite_header",
        skip_serializing_if = "String::is_empty"
    )]
    pub rewrite_header: String,

    #[serde(
        rename = "rewrite-value",
        alias = "rewrite_value",
        skip_serializing_if = "String::is_empty"
    )]
    pub rewrite_value: String,

    #[serde(
        rename = "rewrite-direction",
        alias = "rewrite_direction",
        skip_serializing_if = "String::is_empty"
    )]
    pub rewrite_direction: String,

    #[serde(
        rename = "rewrite-regex",
        alias = "rewrite_regex",
        skip_serializing_if = "String::is_empty"
    )]
    pub rewrite_regex: String,

    #[serde(rename = "continue", skip_serializing_if = "is_false")]
    pub continue_: bool,
}

fn is_false(value: &bool) -> bool {
    !*value
}

// ---------------------------------------------------------------------------
// Nested config sections
// ---------------------------------------------------------------------------

/// `mitm` section.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct MitMConfig {
    pub enabled: bool,
    pub hostname: String,
    #[serde(rename = "ca-p12")]
    pub ca_p12: String,
    #[serde(rename = "ca-p12-base64")]
    pub ca_p12_base64: String,
    #[serde(rename = "ca-passphrase")]
    pub ca_passphrase: String,
    #[serde(rename = "insecure-skip-verify")]
    pub insecure_skip_verify: bool,
}

/// `desync` section.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct DesyncConfig {
    #[serde(rename = "desync-ports", skip_serializing_if = "String::is_empty")]
    pub desync_ports: String,
    #[serde(rename = "reorder-bytes")]
    pub reorder_bytes: u32,
    #[serde(rename = "reorder-packets")]
    pub reorder_packets: u32,
    pub reorder: bool,
    pub inject: bool,
    #[serde(rename = "inject-ttl")]
    pub inject_ttl: u8,
}

impl Default for DesyncConfig {
    fn default() -> Self {
        Self {
            desync_ports: String::new(),
            reorder_bytes: 1500,
            reorder_packets: 8,
            reorder: false,
            inject: false,
            inject_ttl: 3,
        }
    }
}

/// `l3-rewrite` section.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct L3RewriteConfig {
    #[serde(rename = "bpf-offload")]
    pub bpf_offload: bool,
    pub ttl: bool,
    #[serde(rename = "ttl-value")]
    pub ttl_value: u8,
    pub ipid: bool,
    pub tcpwin: bool,
    pub tcpts: bool,
    #[serde(rename = "block-quic")]
    pub block_quic: bool,
}

impl Default for L3RewriteConfig {
    fn default() -> Self {
        Self {
            bpf_offload: false,
            ttl: false,
            ttl_value: DEFAULT_TTL,
            ipid: false,
            tcpwin: false,
            tcpts: false,
            block_quic: false,
        }
    }
}

// ---------------------------------------------------------------------------
// Config
// ---------------------------------------------------------------------------

/// The full UA3F configuration.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Config {
    #[serde(rename = "server-mode")]
    pub server_mode: ServerMode,
    #[serde(rename = "bind-address")]
    pub bind_address: String,
    pub port: i32,

    #[serde(rename = "api-server")]
    pub api_server: String,
    #[serde(rename = "api-server-secret")]
    pub api_server_secret: String,

    #[serde(rename = "log-level")]
    pub log_level: String,

    #[serde(rename = "rewrite-mode")]
    pub rewrite_mode: RewriteMode,

    #[serde(rename = "user-agent")]
    pub user_agent: String,
    #[serde(rename = "user-agent-regex")]
    pub user_agent_regex: String,
    #[serde(rename = "user-agent-partial-replace")]
    pub user_agent_partial_replace: bool,

    #[serde(rename = "include-lan-routes")]
    pub include_lan_routes: bool,

    pub ttl: bool,
    pub ipid: bool,
    #[serde(rename = "tcp_timestamp")]
    pub tcp_timestamp: bool,
    #[serde(rename = "tcp_initial_window")]
    pub tcp_initial_window: bool,

    #[serde(rename = "l3-rewrite")]
    pub l3_rewrite: L3RewriteConfig,

    pub mitm: MitMConfig,

    pub desync: DesyncConfig,

    #[serde(rename = "bpf-offload")]
    pub bpf_offload: bool,

    #[serde(rename = "header-rewrite")]
    pub header_rules: Vec<Rule>,
    #[serde(rename = "header-rewrite-json", skip_serializing_if = "String::is_empty")]
    pub header_rules_json: String,

    #[serde(rename = "body-rewrite")]
    pub body_rules: Vec<Rule>,
    #[serde(rename = "body-rewrite-json", skip_serializing_if = "String::is_empty")]
    pub body_rules_json: String,

    #[serde(rename = "url-redirect")]
    pub url_redirect_rules: Vec<Rule>,
    #[serde(rename = "url-redirect-json", skip_serializing_if = "String::is_empty")]
    pub url_redirect_json: String,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            server_mode: ServerMode::Socks5,
            bind_address: "127.0.0.1".to_string(),
            port: 1080,
            api_server: String::new(),
            api_server_secret: String::new(),
            log_level: "info".to_string(),
            rewrite_mode: RewriteMode::Global,
            user_agent: "FFF".to_string(),
            user_agent_regex: String::new(),
            user_agent_partial_replace: false,
            include_lan_routes: false,
            ttl: false,
            ipid: false,
            tcp_timestamp: false,
            tcp_initial_window: false,
            l3_rewrite: L3RewriteConfig::default(),
            mitm: MitMConfig::default(),
            desync: DesyncConfig::default(),
            bpf_offload: false,
            header_rules: Vec::new(),
            header_rules_json: String::new(),
            body_rules: Vec::new(),
            body_rules_json: String::new(),
            url_redirect_rules: Vec::new(),
            url_redirect_json: String::new(),
        }
    }
}

impl Rule {
    /// Go's `json.Marshal` shape for a config rule. Go's `Rule` struct only
    /// has `json` tags (snake_case), while the YAML template uses the
    /// `match-header` spelling; the API exposes the JSON shape.
    pub fn to_api_json(&self) -> serde_json::Value {
        let mut map = serde_json::Map::new();
        if let Some(enabled) = self.enabled {
            map.insert("enabled".to_string(), serde_json::Value::Bool(enabled));
        }
        map.insert(
            "type".to_string(),
            serde_json::Value::String(self.rule_type.clone()),
        );
        if !self.match_header.is_empty() {
            map.insert(
                "match_header".to_string(),
                serde_json::Value::String(self.match_header.clone()),
            );
        }
        if !self.match_value.is_empty() {
            map.insert(
                "match_value".to_string(),
                serde_json::Value::String(self.match_value.clone()),
            );
        }
        map.insert(
            "action".to_string(),
            serde_json::Value::String(self.action.clone()),
        );
        if !self.rewrite_header.is_empty() {
            map.insert(
                "rewrite_header".to_string(),
                serde_json::Value::String(self.rewrite_header.clone()),
            );
        }
        if !self.rewrite_value.is_empty() {
            map.insert(
                "rewrite_value".to_string(),
                serde_json::Value::String(self.rewrite_value.clone()),
            );
        }
        if !self.rewrite_direction.is_empty() {
            map.insert(
                "rewrite_direction".to_string(),
                serde_json::Value::String(self.rewrite_direction.clone()),
            );
        }
        if !self.rewrite_regex.is_empty() {
            map.insert(
                "rewrite_regex".to_string(),
                serde_json::Value::String(self.rewrite_regex.clone()),
            );
        }
        if self.continue_ {
            map.insert("continue".to_string(), serde_json::Value::Bool(true));
        }
        serde_json::Value::Object(map)
    }
}

impl Config {
    /// `json.Marshal(*config.Config)` as returned by `GET /config`.
    ///
    /// Go's `Config` has YAML tags only, so the JSON keys are the Go field
    /// names, nested structs included. Empty slices marshal as `null` because
    /// the Go values are nil when the key is absent from the YAML.
    pub fn to_api_json(&self) -> serde_json::Value {
        fn rule_list(rules: &[Rule]) -> serde_json::Value {
            if rules.is_empty() {
                serde_json::Value::Null
            } else {
                serde_json::Value::Array(rules.iter().map(Rule::to_api_json).collect())
            }
        }
        serde_json::json!({
            "ServerMode": self.server_mode.as_str(),
            "BindAddress": self.bind_address,
            "Port": self.port,
            "APIServer": self.api_server,
            "APIServerSecret": self.api_server_secret,
            "LogLevel": self.log_level,
            "RewriteMode": self.rewrite_mode.as_str(),
            "UserAgent": self.user_agent,
            "UserAgentRegex": self.user_agent_regex,
            "UserAgentPartialReplace": self.user_agent_partial_replace,
            "IncludeLanRoutes": self.include_lan_routes,
            "TTL": self.ttl,
            "IPID": self.ipid,
            "TCPTimeStamp": self.tcp_timestamp,
            "TCPInitialWindow": self.tcp_initial_window,
            "L3Rewrite": {
                "BPFOffload": self.l3_rewrite.bpf_offload,
                "TTL": self.l3_rewrite.ttl,
                "TTLValue": self.l3_rewrite.ttl_value,
                "IPID": self.l3_rewrite.ipid,
                "TCPWIN": self.l3_rewrite.tcpwin,
                "TCPTS": self.l3_rewrite.tcpts,
                "BLOCKQUIC": self.l3_rewrite.block_quic,
            },
            "MitM": {
                "Enabled": self.mitm.enabled,
                "Hostname": self.mitm.hostname,
                "CAP12": self.mitm.ca_p12,
                "CAP12Base64": self.mitm.ca_p12_base64,
                "CAPassphrase": self.mitm.ca_passphrase,
                "InsecureSkipVerify": self.mitm.insecure_skip_verify,
            },
            "Desync": {
                "DesyncPorts": self.desync.desync_ports,
                "ReorderBytes": self.desync.reorder_bytes,
                "ReorderPackets": self.desync.reorder_packets,
                "Reorder": self.desync.reorder,
                "Inject": self.desync.inject,
                "InjectTTL": self.desync.inject_ttl,
            },
            "BPFOffload": self.bpf_offload,
            "HeaderRules": rule_list(&self.header_rules),
            "HeaderRulesJson": self.header_rules_json,
            "BodyRules": rule_list(&self.body_rules),
            "BodyRulesJson": self.body_rules_json,
            "URLRedirectRules": rule_list(&self.url_redirect_rules),
            "URLRedirectJson": self.url_redirect_json,
        })
    }

    /// Build a config from the merged settings layers.
    ///
    /// Mirrors `config.BuildConfigFromViper`: unmarshal, normalize, merge the
    /// deprecated `l3-rewrite` aliases, validate.
    pub fn from_settings(settings: &Settings) -> Result<Config, ConfigError> {
        Config::from_map(&settings.map)
    }

    fn from_map(map: &Mapping) -> Result<Config, ConfigError> {
        let mut cfg = Config::default();

        if let Some(value) = get_str(map, "server-mode")? {
            cfg.server_mode = ServerMode::parse(&value).ok_or_else(|| {
                validation("Config.ServerMode", "ServerMode", "oneof")
            })?;
        }
        if let Some(value) = get_str(map, "bind-address")? {
            cfg.bind_address = value;
        }
        if let Some(value) = get_i64(map, "port")? {
            cfg.port = i32::try_from(value)
                .map_err(|_| unmarshal("cannot parse 'port' as int: out of range"))?;
        }
        if let Some(value) = get_str(map, "api-server")? {
            cfg.api_server = value;
        }
        if let Some(value) = get_str(map, "api-server-secret")? {
            cfg.api_server_secret = value;
        }
        if let Some(value) = get_str(map, "log-level")? {
            cfg.log_level = value.to_ascii_lowercase();
        }
        if let Some(value) = get_str(map, "rewrite-mode")? {
            cfg.rewrite_mode = RewriteMode::parse(&value).ok_or_else(|| {
                validation("Config.RewriteMode", "RewriteMode", "oneof")
            })?;
        }
        if let Some(value) = get_str(map, "user-agent")? {
            cfg.user_agent = value;
        }
        if let Some(value) = get_str(map, "user-agent-regex")? {
            cfg.user_agent_regex = value;
        }
        if let Some(value) = get_bool(map, "user-agent-partial-replace")? {
            cfg.user_agent_partial_replace = value;
        }
        if let Some(value) = get_bool(map, "include-lan-routes")? {
            cfg.include_lan_routes = value;
        }
        if let Some(value) = get_bool(map, "ttl")? {
            cfg.ttl = value;
        }
        if let Some(value) = get_bool(map, "ipid")? {
            cfg.ipid = value;
        }
        if let Some(value) = get_bool(map, "tcp_timestamp")? {
            cfg.tcp_timestamp = value;
        }
        if let Some(value) = get_bool(map, "tcp_initial_window")? {
            cfg.tcp_initial_window = value;
        }
        if let Some(value) = get_bool(map, "bpf-offload")? {
            cfg.bpf_offload = value;
        }

        cfg.l3_rewrite = l3_rewrite_from_map(map)?;
        cfg.mitm = mitm_from_map(map)?;
        cfg.desync = desync_from_map(map)?;

        cfg.header_rules = rules_from_map(map, "header-rewrite")?;
        cfg.body_rules = rules_from_map(map, "body-rewrite")?;
        cfg.url_redirect_rules = rules_from_map(map, "url-redirect")?;

        if let Some(value) = get_str(map, "header-rewrite-json")? {
            cfg.header_rules_json = value;
        }
        if let Some(value) = get_str(map, "body-rewrite-json")? {
            cfg.body_rules_json = value;
        }
        if let Some(value) = get_str(map, "url-redirect-json")? {
            cfg.url_redirect_json = value;
        }

        // Deprecated top-level flags are aliases of the l3-rewrite ones; both
        // sides end up holding the OR, exactly like `BuildConfigFromViper`.
        let ipid = cfg.ipid || cfg.l3_rewrite.ipid;
        let ttl = cfg.ttl || cfg.l3_rewrite.ttl;
        let tcpts = cfg.tcp_timestamp || cfg.l3_rewrite.tcpts;
        let tcpwin = cfg.tcp_initial_window || cfg.l3_rewrite.tcpwin;
        cfg.ipid = ipid;
        cfg.l3_rewrite.ipid = ipid;
        cfg.ttl = ttl;
        cfg.l3_rewrite.ttl = ttl;
        cfg.tcp_timestamp = tcpts;
        cfg.l3_rewrite.tcpts = tcpts;
        cfg.tcp_initial_window = tcpwin;
        cfg.l3_rewrite.tcpwin = tcpwin;

        cfg.validate()?;
        Ok(cfg)
    }

    fn validate(&self) -> Result<(), ConfigError> {
        if self.bind_address.parse::<IpAddr>().is_err() {
            return Err(validation("Config.BindAddress", "BindAddress", "ip"));
        }
        if self.port < 1 || self.port > 65535 {
            return Err(validation("Config.Port", "Port", "min"));
        }
        if !matches!(
            self.log_level.as_str(),
            "debug" | "info" | "warn" | "error"
        ) {
            return Err(validation("Config.LogLevel", "LogLevel", "oneof"));
        }
        if self.l3_rewrite.ttl_value == 0 {
            return Err(validation(
                "Config.L3Rewrite.TTLValue",
                "TTLValue",
                "min",
            ));
        }

        for (index, rule) in self.header_rules.iter().enumerate() {
            validate_rule_at(rule, &format!("Config.HeaderRules[{index}]"))?;
        }
        for (index, rule) in self.body_rules.iter().enumerate() {
            validate_rule_at(rule, &format!("Config.BodyRules[{index}]"))?;
        }
        for (index, rule) in self.url_redirect_rules.iter().enumerate() {
            validate_rule_at(rule, &format!("Config.URLRedirectRules[{index}]"))?;
        }

        Ok(())
    }
}

/// Validates a single rule the way the Go `validator` struct tags do.
///
/// The rule engine skips invalid rules with a warning, exactly like the Go
/// code does; the configuration loader calls this for every rule it reads.
pub fn validate_rule(rule: &Rule) -> Result<(), ConfigError> {
    validate_rule_at(rule, "Rule")
}

fn validate_rule_at(rule: &Rule, path: &str) -> Result<(), ConfigError> {
    const TYPES: [&str; 11] = [
        "HEADER-KEYWORD",
        "HEADER-REGEX",
        "DEST-PORT",
        "IP-CIDR",
        "SRC-IP",
        "DOMAIN-SUFFIX",
        "DOMAIN-KEYWORD",
        "DOMAIN",
        "DOMAIN-SET",
        "URL-REGEX",
        "FINAL",
    ];
    const ACTIONS: [&str; 10] = [
        "DIRECT",
        "REPLACE",
        "REPLACE-REGEX",
        "DELETE",
        "DROP",
        "ADD",
        "REDIRECT-302",
        "REDIRECT-307",
        "REDIRECT-HEADER",
        "REJECT",
    ];
    const MATCH_VALUE_TYPES: [&str; 10] = [
        "DEST-PORT",
        "HEADER-KEYWORD",
        "HEADER-REGEX",
        "IP-CIDR",
        "SRC-IP",
        "DOMAIN-SUFFIX",
        "DOMAIN-KEYWORD",
        "DOMAIN",
        "DOMAIN-SET",
        "URL-REGEX",
    ];

    if !TYPES.contains(&rule.rule_type.as_str()) {
        return Err(validation(&format!("{path}.Type"), "Type", "oneof"));
    }
    if matches!(rule.rule_type.as_str(), "HEADER-KEYWORD" | "HEADER-REGEX")
        && rule.match_header.is_empty()
    {
        return Err(validation(
            &format!("{path}.MatchHeader"),
            "MatchHeader",
            "required_if",
        ));
    }
    if MATCH_VALUE_TYPES.contains(&rule.rule_type.as_str()) && rule.match_value.is_empty() {
        return Err(validation(
            &format!("{path}.MatchValue"),
            "MatchValue",
            "required_if",
        ));
    }
    if !ACTIONS.contains(&rule.action.as_str()) {
        return Err(validation(&format!("{path}.Action"), "Action", "oneof"));
    }
    if matches!(rule.action.as_str(), "REPLACE" | "REPLACE-REGEX" | "ADD")
        && rule.rewrite_value.is_empty()
    {
        return Err(validation(
            &format!("{path}.RewriteValue"),
            "RewriteValue",
            "required_if",
        ));
    }
    if !rule.rewrite_direction.is_empty()
        && !matches!(rule.rewrite_direction.as_str(), "REQUEST" | "RESPONSE")
    {
        return Err(validation(
            &format!("{path}.RewriteDirection"),
            "RewriteDirection",
            "oneof",
        ));
    }
    if rule.action == "REPLACE-REGEX" && rule.rewrite_regex.is_empty() {
        return Err(validation(
            &format!("{path}.RewriteRegex"),
            "RewriteRegex",
            "required_if",
        ));
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Settings layers
// ---------------------------------------------------------------------------

/// The merged non-default configuration layers (file, environment, flags).
///
/// Callers add layers in increasing priority order; [`Settings::to_config`]
/// applies the defaults and validates the result.
#[derive(Debug, Clone, Default)]
pub struct Settings {
    map: Mapping,
}

impl Settings {
    pub fn new() -> Self {
        Self::default()
    }

    /// Merge a YAML document into the settings (later documents win).
    pub fn merge_yaml_str(&mut self, yaml: &str) -> Result<(), ConfigError> {
        if yaml.trim().is_empty() {
            return Ok(());
        }
        let value: Value =
            serde_yaml::from_str(yaml).map_err(|err| ConfigError::Yaml(err.to_string()))?;
        match value {
            Value::Null => Ok(()),
            Value::Mapping(map) => {
                deep_merge(&mut self.map, map);
                Ok(())
            }
            _ => Err(ConfigError::Yaml(
                "config file root must be a mapping".to_string(),
            )),
        }
    }

    /// Set one dotted key (`l3-rewrite.ttl-value`), highest priority.
    pub fn set(&mut self, key: &str, value: Value) {
        set_path(&mut self.map, key, value);
    }

    pub fn set_str(&mut self, key: &str, value: &str) {
        self.set(key, Value::String(value.to_string()));
    }

    pub fn set_bool(&mut self, key: &str, value: bool) {
        self.set(key, Value::Bool(value));
    }

    pub fn set_i64(&mut self, key: &str, value: i64) {
        self.set(key, Value::Number(value.into()));
    }

    pub fn to_config(&self) -> Result<Config, ConfigError> {
        Config::from_settings(self)
    }
}

/// Build a config from one YAML document, with defaults applied.
pub fn from_yaml_str(yaml: &str) -> Result<Config, ConfigError> {
    let mut settings = Settings::new();
    settings.merge_yaml_str(yaml)?;
    settings.to_config()
}

fn deep_merge(base: &mut Mapping, over: Mapping) {
    for (key, value) in over {
        let merged = match (base.get_mut(&key), value) {
            (Some(Value::Mapping(base_map)), Value::Mapping(over_map)) => {
                deep_merge(base_map, over_map);
                continue;
            }
            (_, value) => value,
        };
        base.insert(key, merged);
    }
}

fn set_path(map: &mut Mapping, path: &str, value: Value) {
    let parts: Vec<&str> = path.split('.').collect();
    let mut current = map;
    for (index, part) in parts.iter().enumerate() {
        let key = Value::String((*part).to_string());
        if index + 1 == parts.len() {
            current.insert(key, value);
            return;
        }
        if !current.contains_key(&key) {
            current.insert(key.clone(), Value::Mapping(Mapping::new()));
        }
        current = match current.get_mut(&key) {
            Some(Value::Mapping(next)) => next,
            _ => return,
        };
    }
}

// ---------------------------------------------------------------------------
// Value helpers (mapstructure weak typing)
// ---------------------------------------------------------------------------

fn get<'a>(map: &'a Mapping, key: &str) -> Option<&'a Value> {
    map.get(Value::String(key.to_string()))
}

fn weak_string(value: &Value) -> Option<String> {
    match value {
        Value::String(text) => Some(text.clone()),
        Value::Number(number) => Some(number.to_string()),
        Value::Bool(flag) => Some(if *flag { "1".into() } else { "0".into() }),
        Value::Null => Some(String::new()),
        _ => None,
    }
}

fn weak_bool(value: &Value) -> Option<bool> {
    match value {
        Value::Bool(flag) => Some(*flag),
        Value::Number(number) => {
            if let Some(integer) = number.as_i64() {
                Some(integer != 0)
            } else {
                number.as_f64().map(|float| float != 0.0)
            }
        }
        Value::String(text) => match text.trim().to_ascii_lowercase().as_str() {
            "1" | "t" | "true" => Some(true),
            "0" | "f" | "false" => Some(false),
            _ => None,
        },
        Value::Null => Some(false),
        _ => None,
    }
}

fn weak_i64(value: &Value) -> Option<i64> {
    match value {
        Value::Number(number) => number
            .as_i64()
            .or_else(|| number.as_u64().and_then(|u| i64::try_from(u).ok()))
            .or_else(|| number.as_f64().map(|float| float as i64)),
        Value::String(text) => text.trim().parse::<i64>().ok(),
        Value::Bool(flag) => Some(if *flag { 1 } else { 0 }),
        Value::Null => Some(0),
        _ => None,
    }
}

fn weak_u64(value: &Value) -> Option<u64> {
    match value {
        Value::Number(number) => {
            if let Some(unsigned) = number.as_u64() {
                Some(unsigned)
            } else if let Some(signed) = number.as_i64() {
                u64::try_from(signed).ok()
            } else {
                number
                    .as_f64()
                    .filter(|float| *float >= 0.0)
                    .map(|float| float as u64)
            }
        }
        Value::String(text) => text.trim().parse::<u64>().ok(),
        Value::Bool(flag) => Some(if *flag { 1 } else { 0 }),
        Value::Null => Some(0),
        _ => None,
    }
}

fn get_str(map: &Mapping, key: &str) -> Result<Option<String>, ConfigError> {
    match get(map, key) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => weak_string(value)
            .map(Some)
            .ok_or_else(|| unmarshal(format!("cannot parse '{key}' as string"))),
    }
}

fn get_bool(map: &Mapping, key: &str) -> Result<Option<bool>, ConfigError> {
    match get(map, key) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => weak_bool(value)
            .map(Some)
            .ok_or_else(|| unmarshal(format!("cannot parse '{key}' as bool"))),
    }
}

fn get_i64(map: &Mapping, key: &str) -> Result<Option<i64>, ConfigError> {
    match get(map, key) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => weak_i64(value)
            .map(Some)
            .ok_or_else(|| unmarshal(format!("cannot parse '{key}' as int"))),
    }
}

fn get_u64(map: &Mapping, key: &str) -> Result<Option<u64>, ConfigError> {
    match get(map, key) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => weak_u64(value)
            .map(Some)
            .ok_or_else(|| unmarshal(format!("cannot parse '{key}' as uint"))),
    }
}

fn get_u8(map: &Mapping, key: &str) -> Result<Option<u8>, ConfigError> {
    match get_u64(map, key)? {
        None => Ok(None),
        Some(value) => u8::try_from(value).map(Some).map_err(|_| {
            unmarshal(format!(
                "cannot parse '{key}' as uint8: {value} overflows uint8"
            ))
        }),
    }
}

fn get_u32(map: &Mapping, key: &str) -> Result<Option<u32>, ConfigError> {
    match get_u64(map, key)? {
        None => Ok(None),
        Some(value) => u32::try_from(value).map(Some).map_err(|_| {
            unmarshal(format!(
                "cannot parse '{key}' as uint32: {value} overflows uint32"
            ))
        }),
    }
}

// ---------------------------------------------------------------------------
// Section parsers
// ---------------------------------------------------------------------------

fn l3_rewrite_from_map(map: &Mapping) -> Result<L3RewriteConfig, ConfigError> {
    let mut config = L3RewriteConfig::default();
    let section = match get(map, "l3-rewrite") {
        None | Some(Value::Null) => return Ok(config),
        Some(Value::Mapping(section)) => section,
        Some(_) => {
            return Err(unmarshal("cannot parse 'l3-rewrite' as a mapping"));
        }
    };

    if let Some(value) = get_bool(section, "bpf-offload")? {
        config.bpf_offload = value;
    }
    if let Some(value) = get_bool(section, "ttl")? {
        config.ttl = value;
    }
    if let Some(value) = get_u8(section, "ttl-value")? {
        config.ttl_value = value;
    }
    if let Some(value) = get_bool(section, "ipid")? {
        config.ipid = value;
    }
    if let Some(value) = get_bool(section, "tcpwin")? {
        config.tcpwin = value;
    }
    if let Some(value) = get_bool(section, "tcpts")? {
        config.tcpts = value;
    }
    if let Some(value) = get_bool(section, "block-quic")? {
        config.block_quic = value;
    }

    Ok(config)
}

fn mitm_from_map(map: &Mapping) -> Result<MitMConfig, ConfigError> {
    let mut config = MitMConfig::default();
    let section = match get(map, "mitm") {
        None | Some(Value::Null) => return Ok(config),
        Some(Value::Mapping(section)) => section,
        Some(_) => return Err(unmarshal("cannot parse 'mitm' as a mapping")),
    };

    if let Some(value) = get_bool(section, "enabled")? {
        config.enabled = value;
    }
    if let Some(value) = get_str(section, "hostname")? {
        config.hostname = value;
    }
    if let Some(value) = get_str(section, "ca-p12")? {
        config.ca_p12 = value;
    }
    if let Some(value) = get_str(section, "ca-p12-base64")? {
        config.ca_p12_base64 = value;
    }
    if let Some(value) = get_str(section, "ca-passphrase")? {
        config.ca_passphrase = value;
    }
    if let Some(value) = get_bool(section, "insecure-skip-verify")? {
        config.insecure_skip_verify = value;
    }

    Ok(config)
}

fn desync_from_map(map: &Mapping) -> Result<DesyncConfig, ConfigError> {
    let mut config = DesyncConfig::default();
    let section = match get(map, "desync") {
        None | Some(Value::Null) => return Ok(config),
        Some(Value::Mapping(section)) => section,
        Some(_) => return Err(unmarshal("cannot parse 'desync' as a mapping")),
    };

    if let Some(value) = get_str(section, "desync-ports")? {
        config.desync_ports = value;
    }
    if let Some(value) = get_u32(section, "reorder-bytes")? {
        config.reorder_bytes = value;
    }
    if let Some(value) = get_u32(section, "reorder-packets")? {
        config.reorder_packets = value;
    }
    if let Some(value) = get_bool(section, "reorder")? {
        config.reorder = value;
    }
    if let Some(value) = get_bool(section, "inject")? {
        config.inject = value;
    }
    if let Some(value) = get_u8(section, "inject-ttl")? {
        config.inject_ttl = value;
    }

    Ok(config)
}

fn rules_from_map(map: &Mapping, key: &str) -> Result<Vec<Rule>, ConfigError> {
    match get(map, key) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Sequence(rules)) => rules.iter().map(rule_from_value).collect(),
        Some(_) => Err(unmarshal(format!(
            "cannot parse '{key}' as a sequence of rules"
        ))),
    }
}

fn rule_from_value(value: &Value) -> Result<Rule, ConfigError> {
    let map = value
        .as_mapping()
        .ok_or_else(|| unmarshal("rule must be a mapping"))?;
    let mut rule = Rule::default();

    if let Some(value) = get_str(map, "type")? {
        rule.rule_type = value;
    }
    if let Some(value) = get_str(map, "match-header")? {
        rule.match_header = value;
    }
    if let Some(value) = get_str(map, "match-value")? {
        rule.match_value = value;
    }
    if let Some(value) = get_str(map, "action")? {
        rule.action = value;
    }
    if let Some(value) = get_str(map, "rewrite-header")? {
        rule.rewrite_header = value;
    }
    if let Some(value) = get_str(map, "rewrite-value")? {
        rule.rewrite_value = value;
    }
    if let Some(value) = get_str(map, "rewrite-direction")? {
        rule.rewrite_direction = value;
    }
    if let Some(value) = get_str(map, "rewrite-regex")? {
        rule.rewrite_regex = value;
    }
    if let Some(value) = get_bool(map, "continue")? {
        rule.continue_ = value;
    }
    if let Some(value) = get_bool(map, "enabled")? {
        rule.enabled = Some(value);
    }

    Ok(rule)
}

// ---------------------------------------------------------------------------
// Error helpers
// ---------------------------------------------------------------------------

fn unmarshal(message: impl Into<String>) -> ConfigError {
    ConfigError::Unmarshal(message.into())
}

fn validation(path: &str, field: &str, tag: &str) -> ConfigError {
    ConfigError::Validation(format!(
        "Key: '{path}' Error:Field validation for '{field}' failed on the '{tag}' tag"
    ))
}

// ---------------------------------------------------------------------------
// Template config
// ---------------------------------------------------------------------------

/// Build the template config and optionally write it to `config.yaml`.
///
/// Mirrors `config.GenerateTemplateConfig(true)`; the `_to` variant exists so
/// tests and callers can choose the output path.
pub fn generate_template_config(write_to_file: bool) -> Result<Config, ConfigError> {
    generate_template_config_to(write_to_file, Path::new("config.yaml"))
}

pub fn generate_template_config_to(
    write_to_file: bool,
    path: &Path,
) -> Result<Config, ConfigError> {
    let config = template_config();
    if write_to_file {
        let data = serde_yaml::to_string(&config)
            .map_err(|err| ConfigError::Marshal(err.to_string()))?;
        std::fs::write(path, data).map_err(|err| ConfigError::Write(err.to_string()))?;
    }
    Ok(config)
}

fn template_config() -> Config {
    Config {
        header_rules: vec![Rule {
            rule_type: "FINAL".to_string(),
            action: "REPLACE".to_string(),
            rewrite_header: "User-Agent".to_string(),
            rewrite_value: "FFF".to_string(),
            ..Rule::default()
        }],
        body_rules: vec![Rule {
            rule_type: "URL-REGEX".to_string(),
            match_value: "^http://ua-check.stagoh.com".to_string(),
            action: "REPLACE-REGEX".to_string(),
            rewrite_direction: "RESPONSE".to_string(),
            rewrite_regex: "User-Agent".to_string(),
            rewrite_value: "UA3F".to_string(),
            ..Rule::default()
        }],
        url_redirect_rules: vec![Rule {
            rule_type: "URL-REGEX".to_string(),
            match_value: "^http://example.com/old-path".to_string(),
            action: "REDIRECT-302".to_string(),
            rewrite_regex: "http://example.com/old-path(.*)".to_string(),
            rewrite_value: "http://example.com/new-path$1".to_string(),
            ..Rule::default()
        }],
        ..Config::default()
    }
}
