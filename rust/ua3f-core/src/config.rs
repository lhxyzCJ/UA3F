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
use std::collections::HashMap;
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
    #[error("failed to parse JSON config: {0}")]
    Json(String),
    #[error("failed to parse TOML config: {0}")]
    Toml(String),
    #[error("failed to parse dotenv config: {0}")]
    Dotenv(String),
    #[error("Unsupported Config Type \"{0}\"")]
    UnsupportedType(String),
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
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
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

/// Normalizes a rule object key the way Go's `encoding/json` field matching
/// does, plus the underscore spelling of the documented hyphenated YAML keys:
/// `MatchHeader`, `match_header` and `match-header` all name `match_header`.
fn normalize_rule_key(key: &str) -> String {
    key.chars()
        .filter(|character| *character != '-' && *character != '_')
        .flat_map(char::to_lowercase)
        .collect()
}

impl<'de> Deserialize<'de> for Rule {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct RuleVisitor;

        impl<'de> serde::de::Visitor<'de> for RuleVisitor {
            type Value = Rule;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a rule object")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                let mut rule = Rule::default();
                while let Some(key) = map.next_key::<String>()? {
                    match normalize_rule_key(&key).as_str() {
                        // `null` for a string field is Go's zero value, and
                        // `null` for `continue` is `false`.
                        "type" => {
                            rule.rule_type =
                                map.next_value::<Option<String>>()?.unwrap_or_default()
                        }
                        "matchheader" => {
                            rule.match_header =
                                map.next_value::<Option<String>>()?.unwrap_or_default()
                        }
                        "matchvalue" => {
                            rule.match_value =
                                map.next_value::<Option<String>>()?.unwrap_or_default()
                        }
                        "action" => {
                            rule.action = map.next_value::<Option<String>>()?.unwrap_or_default()
                        }
                        "rewriteheader" => {
                            rule.rewrite_header =
                                map.next_value::<Option<String>>()?.unwrap_or_default()
                        }
                        "rewritevalue" => {
                            rule.rewrite_value =
                                map.next_value::<Option<String>>()?.unwrap_or_default()
                        }
                        "rewritedirection" => {
                            rule.rewrite_direction =
                                map.next_value::<Option<String>>()?.unwrap_or_default()
                        }
                        "rewriteregex" => {
                            rule.rewrite_regex =
                                map.next_value::<Option<String>>()?.unwrap_or_default()
                        }
                        "continue" => {
                            rule.continue_ = map.next_value::<Option<bool>>()?.unwrap_or(false)
                        }
                        "enabled" => rule.enabled = map.next_value::<Option<bool>>()?,
                        _ => {
                            let _ = map.next_value::<serde::de::IgnoredAny>()?;
                        }
                    }
                }
                Ok(rule)
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Err(E::custom("rule must be a JSON object, not null"))
            }
        }

        deserializer.deserialize_any(RuleVisitor)
    }
}

/// Parses a JSON rule list like Go's `json.Unmarshal` into `[]*config.Rule`:
/// a top-level `null` is an empty list, object keys are case-insensitive and
/// accept both the underscore and hyphen spellings, and `null` string/bool
/// fields decode to their zero value. A `null` element is a clear error (Go
/// panics on it; we deliberately do not reproduce that bug).
pub fn parse_rule_list_json(json: &str) -> Result<Vec<Rule>, serde_json::Error> {
    Ok(serde_json::from_str::<Option<Vec<Rule>>>(json)?.unwrap_or_default())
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
    /// Whether `header-rewrite` was present in the merged config (including
    /// an explicitly empty list). Go distinguishes a nil slice (JSON `null`)
    /// from a non-nil empty slice (JSON `[]`); the rules themselves stay a
    /// plain `Vec` so matching code is unaffected.
    #[serde(skip)]
    pub header_rules_present: bool,
    #[serde(
        rename = "header-rewrite-json",
        skip_serializing_if = "String::is_empty"
    )]
    pub header_rules_json: String,

    #[serde(rename = "body-rewrite")]
    pub body_rules: Vec<Rule>,
    #[serde(skip)]
    pub body_rules_present: bool,
    #[serde(rename = "body-rewrite-json", skip_serializing_if = "String::is_empty")]
    pub body_rules_json: String,

    #[serde(rename = "url-redirect")]
    pub url_redirect_rules: Vec<Rule>,
    #[serde(skip)]
    pub url_redirect_rules_present: bool,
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
            header_rules_present: false,
            header_rules_json: String::new(),
            body_rules: Vec::new(),
            body_rules_present: false,
            body_rules_json: String::new(),
            url_redirect_rules: Vec::new(),
            url_redirect_rules_present: false,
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
    /// names, nested structs included. An absent rule list (nil slice) marshals
    /// as `null`; a list that is present but empty marshals as `[]`.
    pub fn to_api_json(&self) -> serde_json::Value {
        fn rule_list(rules: &[Rule], present: bool) -> serde_json::Value {
            if rules.is_empty() && !present {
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
            "HeaderRules": rule_list(&self.header_rules, self.header_rules_present),
            "HeaderRulesJson": self.header_rules_json,
            "BodyRules": rule_list(&self.body_rules, self.body_rules_present),
            "BodyRulesJson": self.body_rules_json,
            "URLRedirectRules": rule_list(
                &self.url_redirect_rules,
                self.url_redirect_rules_present,
            ),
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
        let mut server_mode_error: Option<&'static str> = None;
        let mut rewrite_mode_error: Option<&'static str> = None;

        if let Some(value) = get_str(map, "server-mode")? {
            match ServerMode::parse(&value) {
                Some(mode) => cfg.server_mode = mode,
                None => {
                    server_mode_error = Some(if value.is_empty() {
                        "required"
                    } else {
                        "oneof"
                    });
                }
            }
        }
        if let Some(value) = get_str(map, "bind-address")? {
            cfg.bind_address = value;
        }
        let port = get_i64(map, "port")?;
        if let Some(value) = port {
            // Go's `Port` is an `int`; the range check below runs on the full
            // value so out-of-range numbers still report `min`/`max`.
            cfg.port = value as i32;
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
            match RewriteMode::parse(&value) {
                Some(mode) => cfg.rewrite_mode = mode,
                None => {
                    rewrite_mode_error = Some(if value.is_empty() {
                        "required"
                    } else {
                        "oneof"
                    });
                }
            }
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

        let (l3_rewrite, ttl_value_raw) = l3_rewrite_from_map(map)?;
        cfg.l3_rewrite = l3_rewrite;
        cfg.mitm = mitm_from_map(map)?;
        cfg.desync = desync_from_map(map)?;

        let (header_rules, header_present) = rules_from_map(map, "header-rewrite")?;
        cfg.header_rules = header_rules;
        cfg.header_rules_present = header_present;
        let (body_rules, body_present) = rules_from_map(map, "body-rewrite")?;
        cfg.body_rules = body_rules;
        cfg.body_rules_present = body_present;
        let (url_redirect_rules, url_present) = rules_from_map(map, "url-redirect")?;
        cfg.url_redirect_rules = url_redirect_rules;
        cfg.url_redirect_rules_present = url_present;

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

        // Collect every validator failure in struct order, like
        // go-playground/validator's `ValidationErrors` (joined by newlines).
        let mut errors = Vec::new();

        if let Some(tag) = server_mode_error {
            errors.push(validation_message("Config.ServerMode", "ServerMode", tag));
        }
        if cfg.bind_address.parse::<IpAddr>().is_err() {
            errors.push(validation_message(
                "Config.BindAddress",
                "BindAddress",
                "ip",
            ));
        }
        if let Some(value) = port {
            // Go's `required` tag catches the zero value before `min` runs.
            let tag = if value == 0 {
                Some("required")
            } else if value < 0 {
                Some("min")
            } else if value > 65535 {
                Some("max")
            } else {
                None
            };
            if let Some(tag) = tag {
                errors.push(validation_message("Config.Port", "Port", tag));
            }
        }
        if cfg.log_level.is_empty() {
            errors.push(validation_message(
                "Config.LogLevel",
                "LogLevel",
                "required",
            ));
        } else if !matches!(cfg.log_level.as_str(), "debug" | "info" | "warn" | "error") {
            errors.push(validation_message("Config.LogLevel", "LogLevel", "oneof"));
        }
        if let Some(tag) = rewrite_mode_error {
            errors.push(validation_message("Config.RewriteMode", "RewriteMode", tag));
        }
        let ttl_value = ttl_value_raw.unwrap_or(u64::from(cfg.l3_rewrite.ttl_value));
        if ttl_value < 1 {
            errors.push(validation_message(
                "Config.L3Rewrite.TTLValue",
                "TTLValue",
                "min",
            ));
        } else if ttl_value > 255 {
            errors.push(validation_message(
                "Config.L3Rewrite.TTLValue",
                "TTLValue",
                "max",
            ));
        }

        for (index, rule) in cfg.header_rules.iter().enumerate() {
            validate_rule_messages(rule, &format!("Config.HeaderRules[{index}]"), &mut errors);
        }
        for (index, rule) in cfg.body_rules.iter().enumerate() {
            validate_rule_messages(rule, &format!("Config.BodyRules[{index}]"), &mut errors);
        }
        for (index, rule) in cfg.url_redirect_rules.iter().enumerate() {
            validate_rule_messages(
                rule,
                &format!("Config.URLRedirectRules[{index}]"),
                &mut errors,
            );
        }

        if errors.is_empty() {
            Ok(cfg)
        } else {
            Err(ConfigError::Validation(errors.join("\n")))
        }
    }
}

/// Validates a single rule the way the Go `validator` struct tags do.
///
/// The rule engine skips invalid rules with a warning, exactly like the Go
/// code does; the configuration loader calls this for every rule it reads.
pub fn validate_rule(rule: &Rule) -> Result<(), ConfigError> {
    let mut errors = Vec::new();
    validate_rule_messages(rule, "Rule", &mut errors);
    if errors.is_empty() {
        Ok(())
    } else {
        Err(ConfigError::Validation(errors.join("\n")))
    }
}

fn validate_rule_messages(rule: &Rule, path: &str, errors: &mut Vec<String>) {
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

    if rule.rule_type.is_empty() {
        errors.push(validation_message(
            &format!("{path}.Type"),
            "Type",
            "required",
        ));
    } else if !TYPES.contains(&rule.rule_type.as_str()) {
        errors.push(validation_message(&format!("{path}.Type"), "Type", "oneof"));
    }
    if matches!(rule.rule_type.as_str(), "HEADER-KEYWORD" | "HEADER-REGEX")
        && rule.match_header.is_empty()
    {
        errors.push(validation_message(
            &format!("{path}.MatchHeader"),
            "MatchHeader",
            "required_if",
        ));
    }
    if MATCH_VALUE_TYPES.contains(&rule.rule_type.as_str()) && rule.match_value.is_empty() {
        errors.push(validation_message(
            &format!("{path}.MatchValue"),
            "MatchValue",
            "required_if",
        ));
    }
    if rule.action.is_empty() {
        errors.push(validation_message(
            &format!("{path}.Action"),
            "Action",
            "required",
        ));
    } else if !ACTIONS.contains(&rule.action.as_str()) {
        errors.push(validation_message(
            &format!("{path}.Action"),
            "Action",
            "oneof",
        ));
    }
    if matches!(rule.action.as_str(), "REPLACE" | "REPLACE-REGEX" | "ADD")
        && rule.rewrite_value.is_empty()
    {
        errors.push(validation_message(
            &format!("{path}.RewriteValue"),
            "RewriteValue",
            "required_if",
        ));
    }
    if !rule.rewrite_direction.is_empty()
        && !matches!(rule.rewrite_direction.as_str(), "REQUEST" | "RESPONSE")
    {
        errors.push(validation_message(
            &format!("{path}.RewriteDirection"),
            "RewriteDirection",
            "oneof",
        ));
    }
    if rule.action == "REPLACE-REGEX" && rule.rewrite_regex.is_empty() {
        errors.push(validation_message(
            &format!("{path}.RewriteRegex"),
            "RewriteRegex",
            "required_if",
        ));
    }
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
    ///
    /// Mirrors Viper's YAML reader: a leading UTF-8 BOM is ignored, only the
    /// first document is read, `<<` merge keys are resolved, mapping keys are
    /// lowercased recursively and dotted keys are expanded into nested maps
    /// (with the dotted spelling winning over an explicit nested map).
    pub fn merge_yaml_str(&mut self, yaml: &str) -> Result<(), ConfigError> {
        let yaml = yaml.strip_prefix('\u{feff}').unwrap_or(yaml);
        if yaml.trim().is_empty() {
            return Ok(());
        }
        let mut documents = serde_yaml::Deserializer::from_str(yaml);
        let Some(first) = documents.next() else {
            return Ok(());
        };
        let mut value: Value =
            Value::deserialize(first).map_err(|err| ConfigError::Yaml(err.to_string()))?;
        value
            .apply_merge()
            .map_err(|err| ConfigError::Yaml(err.to_string()))?;
        let value = normalize_value(value);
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

    /// Read a config file, dispatching on its extension the way Viper does.
    pub fn merge_file(&mut self, path: &Path) -> Result<(), ConfigError> {
        let extension = path
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(file_extension)
            .unwrap_or("");
        // Viper checks the extension before it touches the file, so an
        // unknown type is reported even when the path does not exist. The
        // registered decoders are YAML, JSON, TOML and the dotenv codec
        // (`env`/`dotenv`); ini/properties/hcl/tfvars fail in Go too.
        if !matches!(
            extension,
            "yaml" | "yml" | "json" | "toml" | "env" | "dotenv"
        ) {
            return Err(ConfigError::UnsupportedType(extension.to_string()));
        }
        let contents = std::fs::read_to_string(path).map_err(|error| ConfigError::Read {
            path: path.display().to_string(),
            reason: error.to_string(),
        })?;
        self.merge_str_with_extension(&contents, extension)
    }

    /// Parse `contents` as the Viper config type named by `extension`
    /// (`yaml`, `yml`, `json` or `toml`, without the dot).
    ///
    /// Viper's extension match is case-sensitive (`config.YAML` is rejected)
    /// and unknown extensionless files are rejected too, so this mirrors that.
    pub fn merge_str_with_extension(
        &mut self,
        contents: &str,
        extension: &str,
    ) -> Result<(), ConfigError> {
        let extension = extension.strip_prefix('.').unwrap_or(extension);
        match extension {
            "yaml" | "yml" => self.merge_yaml_str(contents),
            "json" => self.merge_json_str(contents),
            "toml" => self.merge_toml_str(contents),
            "env" | "dotenv" => self.merge_dotenv_str(contents),
            other => Err(ConfigError::UnsupportedType(other.to_string())),
        }
    }

    fn merge_json_str(&mut self, json: &str) -> Result<(), ConfigError> {
        let value: serde_json::Value =
            serde_json::from_str(json).map_err(|err| ConfigError::Json(err.to_string()))?;
        let value = match value {
            serde_json::Value::Null => return Ok(()),
            serde_json::Value::Object(_) => {
                serde_yaml::to_value(value).map_err(|err| ConfigError::Json(err.to_string()))?
            }
            _ => {
                return Err(ConfigError::Json(
                    "config file root must be a mapping".to_string(),
                ))
            }
        };
        let value = normalize_value(value);
        match value {
            Value::Null => Ok(()),
            Value::Mapping(map) => {
                deep_merge(&mut self.map, map);
                Ok(())
            }
            _ => Err(ConfigError::Json(
                "config file root must be a mapping".to_string(),
            )),
        }
    }

    fn merge_toml_str(&mut self, toml_text: &str) -> Result<(), ConfigError> {
        let value: toml::Value =
            toml::from_str(toml_text).map_err(|err| ConfigError::Toml(err.to_string()))?;
        let value =
            serde_yaml::to_value(value).map_err(|err| ConfigError::Toml(err.to_string()))?;
        let value = normalize_value(value);
        match value {
            Value::Null => Ok(()),
            Value::Mapping(map) => {
                deep_merge(&mut self.map, map);
                Ok(())
            }
            _ => Err(ConfigError::Toml(
                "config file root must be a mapping".to_string(),
            )),
        }
    }

    /// Merge a `.env`/`.dotenv` document through Viper's dotenv codec, which
    /// uses `gotenv.StrictParse` (keys without hyphens, optional `export`,
    /// quoting and `${VAR}` expansion).
    fn merge_dotenv_str(&mut self, contents: &str) -> Result<(), ConfigError> {
        let entries = parse_dotenv(contents).map_err(ConfigError::Dotenv)?;
        let mut map = Mapping::new();
        for (key, value) in entries {
            map.insert(Value::String(key), Value::String(value));
        }
        let value = normalize_value(Value::Mapping(map));
        match value {
            Value::Mapping(map) => {
                deep_merge(&mut self.map, map);
                Ok(())
            }
            _ => Ok(()),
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

/// Build a config from a file, choosing the parser from the file extension
/// like Viper (`yaml`/`yml`/`json`/`toml`).
pub fn from_file(path: &Path) -> Result<Config, ConfigError> {
    let mut settings = Settings::new();
    settings.merge_file(path)?;
    settings.to_config()
}

/// The extension Viper's `getConfigType` would derive: everything after the
/// final dot, including for hidden files such as `.yaml`.
fn file_extension(name: &str) -> Option<&str> {
    name.rfind('.').map(|index| &name[index + 1..])
}

// ---------------------------------------------------------------------------
// Dotenv (Viper's gotenv.StrictParse codec)
// ---------------------------------------------------------------------------

/// Parse a `.env` document the way Viper's `dotenv` decoder does
/// (`gotenv.StrictParse`): every non-empty, non-comment line must match
/// `KEY=VALUE` (or `KEY: VALUE`), keys are `[\w.]+` (so hyphens are rejected),
/// `export ` is optional, quotes and `${VAR}` expansion follow gotenv, and
/// malformed lines are an error instead of being skipped.
fn parse_dotenv(contents: &str) -> Result<Vec<(String, String)>, String> {
    let contents = contents.strip_prefix('\u{feff}').unwrap_or(contents);
    let lines = split_dotenv_lines(contents);
    let mut entries: Vec<(String, String)> = Vec::new();
    let mut lookup: HashMap<String, String> = HashMap::new();

    let mut index = 0;
    while index < lines.len() {
        let mut line = lines[index].trim().to_string();
        index += 1;
        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        // gotenv joins subsequent physical lines until the opening quote is
        // closed; a still-open quote at EOF is a hard error.
        let mut quote = dotenv_open_quote(&line);
        while let Some(open) = quote {
            if index >= lines.len() {
                return Err("missing quotes".to_string());
            }
            line.push('\n');
            line.push_str(lines[index]);
            index += 1;
            if dotenv_line_closes_quote(lines[index - 1], open) {
                quote = None;
            }
        }

        let (key, value) = parse_dotenv_line(&line, &lookup)?;
        if let Some(entry) = entries.iter_mut().find(|(existing, _)| *existing == key) {
            entry.1 = value.clone();
        } else {
            entries.push((key.clone(), value.clone()));
        }
        lookup.insert(key, value);
    }

    Ok(entries)
}

/// Split on CR, LF or CRLF, like gotenv's custom `bufio.Scanner` split.
fn split_dotenv_lines(text: &str) -> Vec<&str> {
    let bytes = text.as_bytes();
    let mut lines = Vec::new();
    let mut start = 0;
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'\r' || bytes[index] == b'\n' {
            lines.push(&text[start..index]);
            if bytes[index] == b'\r' && index + 1 < bytes.len() && bytes[index + 1] == b'\n' {
                index += 1;
            }
            start = index + 1;
        }
        index += 1;
    }
    if start < text.len() {
        lines.push(&text[start..]);
    }
    lines
}

/// Detects an opening quote that is missing its closing quote on this line.
/// The delimiter and quote scan mirror gotenv's pre-parse logic.
fn dotenv_open_quote(line: &str) -> Option<char> {
    let index = line.find('=').or_else(|| line.find(':'))?;
    if index == 0 || index + 1 >= line.len() {
        return None;
    }
    let value = line[index + 1..].trim();
    let quote = value.chars().next()?;
    if quote != '"' && quote != '\'' {
        return None;
    }
    let rest = value[quote.len_utf8()..].trim();
    if dotenv_contains_unescaped_quote(rest, quote) {
        None
    } else {
        Some(quote)
    }
}

fn dotenv_line_closes_quote(line: &str, quote: char) -> bool {
    let trimmed = line.trim_end();
    dotenv_contains_unescaped_quote(trimmed, quote)
}

fn dotenv_contains_unescaped_quote(text: &str, quote: char) -> bool {
    let mut escaped = false;
    for ch in text.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == quote {
            return true;
        }
    }
    false
}

/// Returns the byte index of the closing quote when the value starts with one
/// and only whitespace or a `#` comment follows it.
fn find_dotenv_closing_quote(value: &str, quote: char) -> Option<usize> {
    let mut escaped = false;
    for (index, ch) in value.char_indices().skip(1) {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == quote {
            let suffix = value[index + ch.len_utf8()..].trim();
            if suffix.is_empty() || suffix.starts_with('#') {
                return Some(index);
            }
        }
    }
    None
}

fn parse_dotenv_line(
    line: &str,
    lookup: &HashMap<String, String>,
) -> Result<(String, String), String> {
    let original = line.trim();
    let mut rest = original;
    if let Some(after) = rest.strip_prefix("export") {
        if after.starts_with(char::is_whitespace) {
            rest = after.trim_start();
        }
    }

    let key_end = rest
        .find(|ch: char| !(ch.is_ascii_alphanumeric() || ch == '_' || ch == '.'))
        .unwrap_or(rest.len());
    if key_end == 0 {
        return Err(dotenv_format_error(original));
    }
    let key = rest[..key_end].to_string();
    rest = &rest[key_end..];

    let after_separator = if let Some(after) = rest.trim_start().strip_prefix('=') {
        after.trim_start()
    } else if let Some(after) = rest.trim_start().strip_prefix(':') {
        if !after.starts_with(char::is_whitespace) {
            return Err(dotenv_format_error(original));
        }
        after.trim_start()
    } else {
        return Err(dotenv_format_error(original));
    };

    let raw = after_separator.trim_end();
    let (value, double_quoted, single_quoted) = match raw.chars().next() {
        Some(quote @ ('"' | '\'')) => match find_dotenv_closing_quote(raw, quote) {
            Some(close) => (
                raw[quote.len_utf8()..close].to_string(),
                quote == '"',
                quote == '\'',
            ),
            None => unquoted_dotenv_value(raw),
        },
        _ => unquoted_dotenv_value(raw),
    };

    let value = if double_quoted {
        let value = value.replace("\\n", "\n").replace("\\r", "\r");
        dotenv_unescape_except_dollar(&value)
    } else {
        value
    };
    let value = if single_quoted {
        value
    } else {
        expand_dotenv_vars(&value, lookup)
    };

    Ok((key, value))
}

/// The unquoted regex alternative (`[^#\n]+`) followed by gotenv's
/// `strings.TrimSpace`; a fully quoted value is still unquoted here only when
/// the strict quoted branch did not apply.
fn unquoted_dotenv_value(raw: &str) -> (String, bool, bool) {
    let value = raw.split('#').next().unwrap_or("").trim().to_string();
    let bytes = value.as_bytes();
    if bytes.len() >= 2 && bytes[0] == b'"' && bytes[bytes.len() - 1] == b'"' {
        (value[1..value.len() - 1].to_string(), true, false)
    } else if bytes.len() >= 2 && bytes[0] == b'\'' && bytes[bytes.len() - 1] == b'\'' {
        (value[1..value.len() - 1].to_string(), false, true)
    } else {
        (value, false, false)
    }
}

fn dotenv_format_error(line: &str) -> String {
    format!("line `{line}` doesn't match format")
}

/// gotenv unescapes every `\X` except `\$` (which is left for the variable
/// expansion pass) after handling the `\n`/`\r` escapes.
fn dotenv_unescape_except_dollar(value: &str) -> String {
    let chars: Vec<char> = value.chars().collect();
    let mut out = String::new();
    let mut index = 0;
    while index < chars.len() {
        if chars[index] == '\\' && index + 1 < chars.len() && chars[index + 1] != '$' {
            out.push(chars[index + 1]);
            index += 2;
        } else {
            out.push(chars[index]);
            index += 1;
        }
    }
    out
}

/// gotenv's `variablePattern` expansion. Unescaped variables are looked up in
/// the process environment first, then in values parsed earlier in the file;
/// `\$` escapes an expansion. Single-quoted values skip this pass entirely.
fn expand_dotenv_vars(value: &str, lookup: &HashMap<String, String>) -> String {
    let chars: Vec<char> = value.chars().collect();
    let mut out = String::new();
    let mut index = 0;
    while index < chars.len() {
        if chars[index] == '\\' && index + 1 < chars.len() && chars[index + 1] == '$' {
            let (_, end) = dotenv_variable_match(&chars, index + 1);
            out.extend(&chars[index + 1..end]);
            index = end;
            continue;
        }
        if chars[index] == '$' {
            let (name, end) = dotenv_variable_match(&chars, index);
            match name {
                Some(name) => {
                    let replacement = std::env::var(&name)
                        .ok()
                        .or_else(|| lookup.get(&name).cloned())
                        .unwrap_or_default();
                    out.push_str(&replacement);
                }
                None => out.extend(&chars[index..end]),
            }
            index = end;
            continue;
        }
        out.push(chars[index]);
        index += 1;
    }
    out
}

/// Matches gotenv's `(\\)?(\$)(\{?([A-Z0-9_]+)?\}?)` suffix starting at `$`.
/// Returns the optional variable name and the exclusive end index.
fn dotenv_variable_match(chars: &[char], dollar: usize) -> (Option<String>, usize) {
    let mut index = dollar + 1;
    let mut braced = false;
    if index < chars.len() && chars[index] == '{' {
        braced = true;
        index += 1;
    }
    let name_start = index;
    while index < chars.len()
        && (chars[index].is_ascii_uppercase()
            || chars[index].is_ascii_digit()
            || chars[index] == '_')
    {
        index += 1;
    }
    let name = if index > name_start {
        Some(chars[name_start..index].iter().collect())
    } else {
        None
    };
    if braced && index < chars.len() && chars[index] == '}' {
        index += 1;
    }
    (name, index)
}

/// Recursively lowercase mapping keys (Viper `insensitiviseMap`) and expand
/// dotted keys into nested mappings (Viper's `Get`/`AllSettings` path lookup).
///
/// A literal dotted key wins over an explicit nested mapping, independent of
/// YAML ordering, because Viper resolves the longest key prefix first.
fn normalize_value(value: Value) -> Value {
    match value {
        Value::Mapping(map) => Value::Mapping(normalize_mapping(map)),
        Value::Sequence(sequence) => {
            Value::Sequence(sequence.into_iter().map(normalize_value).collect())
        }
        other => other,
    }
}

fn normalize_mapping(map: Mapping) -> Mapping {
    let mut plain = Mapping::new();
    let mut dotted = Vec::new();

    for (key, value) in map {
        let value = normalize_value(value);
        match key {
            Value::String(key) => {
                let key = key.to_lowercase();
                if key.contains('.') {
                    let parts = key.split('.').map(str::to_string).collect::<Vec<_>>();
                    dotted.push((parts, value));
                } else {
                    plain.insert(Value::String(key), value);
                }
            }
            other => {
                plain.insert(other, value);
            }
        }
    }

    // Dotted keys are applied after the plain entries so that
    // `l3-rewrite.ttl-value` overrides an explicit `l3-rewrite: {ttl-value:…}`.
    for (parts, value) in dotted {
        insert_dotted(&mut plain, &parts, value);
    }
    plain
}

fn insert_dotted(map: &mut Mapping, parts: &[String], value: Value) {
    let Some((last, parents)) = parts.split_last() else {
        return;
    };
    let mut current = map;
    for part in parents {
        let Some(next) = child_mapping(current, part) else {
            // Viper ignores dotted paths that run through a non-map scalar.
            // A null parent is treated as an empty mapping so an explicitly
            // blank section (`desync:`) does not discard the dotted value.
            return;
        };
        current = next;
    }
    current.insert(Value::String(last.clone()), value);
}

/// Returns the nested mapping for `part`, creating it when absent. An explicit
/// YAML `null` section is replaced by an empty mapping and then descended into;
/// a non-null scalar still blocks the path (Go's Viper cannot traverse it).
///
/// Go's `viper.Unmarshal` builds `AllSettings` from an unordered key list, so
/// with a null parent it applies or drops nested env/flag values
/// nondeterministically. Applying them is deterministic and follows Viper's
/// documented precedence (config file < environment < flags).
fn child_mapping<'a>(current: &'a mut Mapping, part: &str) -> Option<&'a mut Mapping> {
    let key = Value::String(part.to_string());
    if !current.contains_key(&key) {
        current.insert(key.clone(), Value::Mapping(Mapping::new()));
    }
    let value = current.get_mut(&key)?;
    if value.is_null() {
        *value = Value::Mapping(Mapping::new());
    }
    match value {
        Value::Mapping(next) => Some(next),
        _ => None,
    }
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
    for part in &parts[..parts.len() - 1] {
        let Some(next) = child_mapping(current, part) else {
            return;
        };
        current = next;
    }
    current.insert(Value::String(parts[parts.len() - 1].to_string()), value);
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
        Value::Number(number) => Some(format_number(number)),
        Value::Bool(flag) => Some(if *flag { "1".into() } else { "0".into() }),
        Value::Null => Some(String::new()),
        _ => None,
    }
}

/// Go `strconv.FormatFloat(f, 'f', -1, 64)` formatting used by mapstructure
/// when a number is decoded into a string (`1.0` -> `"1"`, `1e3` -> `"1000"`).
fn format_number(number: &serde_yaml::Number) -> String {
    if let Some(value) = number.as_i64() {
        value.to_string()
    } else if let Some(value) = number.as_u64() {
        value.to_string()
    } else if let Some(value) = number.as_f64() {
        format_go_float(value)
    } else {
        number.to_string()
    }
}

fn format_go_float(value: f64) -> String {
    if value.is_nan() {
        "NaN".to_string()
    } else if value.is_infinite() {
        if value.is_sign_positive() {
            "+Inf".to_string()
        } else {
            "-Inf".to_string()
        }
    } else {
        // Rust's `Display` also prints the shortest round-trip representation
        // in plain decimal notation (never exponent notation), matching
        // Go's `'f'` format.
        format!("{value}")
    }
}

/// Go `strconv.ParseBool` spellings; note that whitespace is not trimmed.
fn parse_go_bool(text: &str) -> Option<bool> {
    match text {
        "1" | "t" | "T" | "TRUE" | "true" | "True" => Some(true),
        "0" | "f" | "F" | "FALSE" | "false" | "False" => Some(false),
        _ => None,
    }
}

fn weak_bool(value: &Value) -> Option<bool> {
    match value {
        Value::Bool(flag) => Some(*flag),
        Value::Number(number) => {
            if let Some(integer) = number.as_i64() {
                Some(integer != 0)
            } else if let Some(integer) = number.as_u64() {
                Some(integer != 0)
            } else {
                number.as_f64().map(|float| float != 0.0)
            }
        }
        Value::String(text) => {
            if text.is_empty() {
                // mapstructure treats an empty string as the zero value.
                Some(false)
            } else {
                parse_go_bool(text)
            }
        }
        Value::Null => Some(false),
        _ => None,
    }
}

fn weak_i64(value: &Value) -> Option<i64> {
    match value {
        Value::Number(number) => {
            if let Some(integer) = number.as_i64() {
                Some(integer)
            } else if let Some(integer) = number.as_u64() {
                // Go's reflect.SetInt truncates/wraps when weak decoding.
                Some(integer as i64)
            } else {
                number.as_f64().map(go_float_to_i64)
            }
        }
        Value::String(text) => {
            if text.is_empty() {
                Some(0)
            } else {
                go_parse_int(text, 64)
            }
        }
        Value::Bool(flag) => Some(i64::from(*flag)),
        Value::Null => Some(0),
        _ => None,
    }
}

fn weak_u64_bits(value: &Value, bits: u32) -> Option<u64> {
    match value {
        Value::Number(number) => {
            let raw = number_to_u64(number);
            Some(match bits {
                8 => u64::from(raw as u8),
                32 => u64::from(raw as u32),
                _ => raw,
            })
        }
        Value::String(text) => {
            let text = if text.is_empty() { "0" } else { text.as_str() };
            go_parse_uint(text, bits)
        }
        Value::Bool(flag) => Some(u64::from(*flag)),
        Value::Null => Some(0),
        _ => None,
    }
}

fn weak_u64(value: &Value) -> Option<u64> {
    weak_u64_bits(value, 64)
}

fn number_to_u64(number: &serde_yaml::Number) -> u64 {
    if let Some(integer) = number.as_i64() {
        integer as u64
    } else if let Some(integer) = number.as_u64() {
        integer
    } else if let Some(float) = number.as_f64() {
        go_float_to_u64(float)
    } else {
        0
    }
}

/// Go's conversion of a float to `int64` on amd64: out-of-range and non-finite
/// values become `math.MinInt64` (the x86 `CVTTSD2SI` result).
fn go_float_to_i64(value: f64) -> i64 {
    const TWO_POW_63: f64 = 9_223_372_036_854_775_808.0;
    if value.is_nan() || value >= TWO_POW_63 || value < -TWO_POW_63 {
        i64::MIN
    } else {
        value as i64
    }
}

/// Go's conversion of a float to `uint64` on amd64. Negative values wrap via
/// their `int64` conversion; values at or above `2^64` produce 0.
fn go_float_to_u64(value: f64) -> u64 {
    const TWO_POW_63: f64 = 9_223_372_036_854_775_808.0;
    if value.is_nan() {
        return 1u64 << 63;
    }
    if value < 0.0 {
        return go_float_to_i64(value) as u64;
    }
    if value < TWO_POW_63 {
        return value as u64;
    }
    let shifted = value - TWO_POW_63;
    let converted = if shifted >= TWO_POW_63 {
        i64::MIN
    } else {
        shifted as i64
    };
    (converted as u64).wrapping_add(1u64 << 63)
}

/// Go `strconv.ParseInt(text, 0, bits)`: base is inferred from an optional
/// `0x`/`0b`/`0o` prefix or a leading zero (legacy octal), and `_` separators
/// are accepted between digits. Whitespace is not trimmed, and `+`/`-` are
/// accepted for the signed variant.
///
/// Public so the CLI can apply pflag's base-0 parsing to numeric flags while
/// the YAML numeric path continues to use it through the weak decoders.
pub fn go_parse_int(text: &str, bits: u32) -> Option<i64> {
    let (negative, base, digits, explicit_prefix) = split_go_number(text, true)?;
    let magnitude = parse_go_digits(digits, base, explicit_prefix)?;
    let limit: u128 = if negative {
        1u128 << (bits - 1)
    } else {
        (1u128 << (bits - 1)) - 1
    };
    if magnitude > limit {
        return None;
    }
    let value = if negative {
        -(magnitude as i128)
    } else {
        magnitude as i128
    };
    i64::try_from(value).ok()
}

/// Go `strconv.ParseUint(text, 0, bits)`: like [`go_parse_int`] but a sign is
/// rejected and the result must fit the requested bit width.
pub fn go_parse_uint(text: &str, bits: u32) -> Option<u64> {
    let (_, base, digits, explicit_prefix) = split_go_number(text, false)?;
    let magnitude = parse_go_digits(digits, base, explicit_prefix)?;
    let limit: u128 = if bits >= 64 {
        u128::from(u64::MAX)
    } else {
        (1u128 << bits) - 1
    };
    if magnitude > limit {
        return None;
    }
    u64::try_from(magnitude).ok()
}

fn split_go_number(text: &str, signed: bool) -> Option<(bool, u32, &str, bool)> {
    let bytes = text.as_bytes();
    let mut index = 0;
    let mut negative = false;
    if let Some(&first) = bytes.first() {
        match first {
            b'+' => {
                if !signed {
                    return None;
                }
                index = 1;
            }
            b'-' => {
                if !signed {
                    return None;
                }
                negative = true;
                index = 1;
            }
            _ => {}
        }
    }
    let rest = &text[index..];
    if rest.is_empty() {
        return None;
    }
    if let Some((base, prefix_len)) = go_number_prefix(rest) {
        return Some((negative, base, &rest[prefix_len..], true));
    }
    if rest.len() > 1 && rest.starts_with('0') {
        return Some((negative, 8, rest, false));
    }
    Some((negative, 10, rest, false))
}

fn go_number_prefix(text: &str) -> Option<(u32, usize)> {
    let bytes = text.as_bytes();
    if bytes.len() >= 2 && bytes[0] == b'0' {
        return match bytes[1] {
            b'x' | b'X' => Some((16, 2)),
            b'b' | b'B' => Some((2, 2)),
            b'o' | b'O' => Some((8, 2)),
            _ => None,
        };
    }
    None
}

fn parse_go_digits(digits: &str, base: u32, explicit_prefix: bool) -> Option<u128> {
    if digits.is_empty() {
        return None;
    }
    let bytes = digits.as_bytes();
    let mut value: u128 = 0;
    for (index, &byte) in bytes.iter().enumerate() {
        if byte == b'_' {
            let previous_is_digit = index > 0 && is_base_digit(bytes[index - 1], base);
            let next_is_digit = index + 1 < bytes.len() && is_base_digit(bytes[index + 1], base);
            let after_prefix = index == 0 && explicit_prefix && next_is_digit;
            if !(previous_is_digit && next_is_digit) && !after_prefix {
                return None;
            }
            continue;
        }
        if !is_base_digit(byte, base) {
            return None;
        }
        value = value.checked_mul(u128::from(base))?;
        value = value.checked_add(u128::from(digit_value(byte)))?;
    }
    Some(value)
}

fn is_base_digit(byte: u8, base: u32) -> bool {
    match base {
        2 => matches!(byte, b'0' | b'1'),
        8 => matches!(byte, b'0'..=b'7'),
        10 => byte.is_ascii_digit(),
        16 => byte.is_ascii_hexdigit(),
        _ => false,
    }
}

fn digit_value(byte: u8) -> u32 {
    match byte {
        b'0'..=b'9' => u32::from(byte - b'0'),
        b'a'..=b'f' => u32::from(byte - b'a') + 10,
        b'A'..=b'F' => u32::from(byte - b'A') + 10,
        _ => 0,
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
    match get(map, key) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => weak_u64_bits(value, 8)
            .map(|value| Some(value as u8))
            .ok_or_else(|| unmarshal(format!("cannot parse '{key}' as uint8"))),
    }
}

fn get_u32(map: &Mapping, key: &str) -> Result<Option<u32>, ConfigError> {
    match get(map, key) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => weak_u64_bits(value, 32)
            .map(|value| Some(value as u32))
            .ok_or_else(|| unmarshal(format!("cannot parse '{key}' as uint32"))),
    }
}

// ---------------------------------------------------------------------------
// Section parsers
// ---------------------------------------------------------------------------

fn l3_rewrite_from_map(map: &Mapping) -> Result<(L3RewriteConfig, Option<u64>), ConfigError> {
    let mut config = L3RewriteConfig::default();
    let mut ttl_value_raw = None;
    let section = match get(map, "l3-rewrite") {
        None | Some(Value::Null) => return Ok((config, ttl_value_raw)),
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
    if let Some(value) = get_u64(section, "ttl-value")? {
        ttl_value_raw = Some(value);
        // Keep the raw value for validation (`uint` is 64-bit in Go); only
        // values that pass validation are ever used as a TTL.
        config.ttl_value = if value <= u64::from(u8::MAX) {
            value as u8
        } else {
            0
        };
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

    Ok((config, ttl_value_raw))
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

fn rules_from_map(map: &Mapping, key: &str) -> Result<(Vec<Rule>, bool), ConfigError> {
    match get(map, key) {
        None | Some(Value::Null) => Ok((Vec::new(), false)),
        Some(Value::Sequence(rules)) => {
            let rules = rules
                .iter()
                .map(rule_from_value)
                .collect::<Result<_, _>>()?;
            Ok((rules, true))
        }
        // mapstructure accepts a single mapping where a slice is expected and
        // decodes it as a one-element slice.
        Some(value @ Value::Mapping(_)) => Ok((vec![rule_from_value(value)?], true)),
        Some(_) => Err(unmarshal(format!(
            "cannot parse '{key}' as a sequence of rules"
        ))),
    }
}

fn rule_from_value(value: &Value) -> Result<Rule, ConfigError> {
    let map = match value {
        // A null sequence element decodes into a zero-valued rule in Go (and
        // then fails validation).
        Value::Null => return Ok(Rule::default()),
        Value::Mapping(map) => map,
        _ => return Err(unmarshal("rule must be a mapping")),
    };
    let mut rule = Rule::default();

    if let Some(value) = rule_get_str(map, "type")? {
        rule.rule_type = value;
    }
    if let Some(value) = rule_get_str(map, "match-header")? {
        rule.match_header = value;
    }
    if let Some(value) = rule_get_str(map, "match-value")? {
        rule.match_value = value;
    }
    if let Some(value) = rule_get_str(map, "action")? {
        rule.action = value;
    }
    if let Some(value) = rule_get_str(map, "rewrite-header")? {
        rule.rewrite_header = value;
    }
    if let Some(value) = rule_get_str(map, "rewrite-value")? {
        rule.rewrite_value = value;
    }
    if let Some(value) = rule_get_str(map, "rewrite-direction")? {
        rule.rewrite_direction = value;
    }
    if let Some(value) = rule_get_str(map, "rewrite-regex")? {
        rule.rewrite_regex = value;
    }
    if let Some(value) = rule_get_bool(map, "continue")? {
        rule.continue_ = value;
    }
    if let Some(value) = rule_get_bool(map, "enabled")? {
        rule.enabled = Some(value);
    }

    Ok(rule)
}

/// Looks up a rule field accepting the same key spellings as the JSON
/// deserializer (`match_header`, `match-header`, `MatchHeader`, ...).
fn rule_get<'a>(map: &'a Mapping, key: &str) -> Option<&'a Value> {
    let wanted = normalize_rule_key(key);
    map.iter().find_map(|(name, value)| match name {
        Value::String(name) if normalize_rule_key(name) == wanted => Some(value),
        _ => None,
    })
}

fn rule_get_str(map: &Mapping, key: &str) -> Result<Option<String>, ConfigError> {
    match rule_get(map, key) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => weak_string(value)
            .map(Some)
            .ok_or_else(|| unmarshal(format!("cannot parse '{key}' as string"))),
    }
}

fn rule_get_bool(map: &Mapping, key: &str) -> Result<Option<bool>, ConfigError> {
    match rule_get(map, key) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => weak_bool(value)
            .map(Some)
            .ok_or_else(|| unmarshal(format!("cannot parse '{key}' as bool"))),
    }
}

// ---------------------------------------------------------------------------
// Error helpers
// ---------------------------------------------------------------------------

fn unmarshal(message: impl Into<String>) -> ConfigError {
    ConfigError::Unmarshal(message.into())
}

fn validation_message(path: &str, field: &str, tag: &str) -> String {
    format!("Key: '{path}' Error:Field validation for '{field}' failed on the '{tag}' tag")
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
        let data =
            serde_yaml::to_string(&config).map_err(|err| ConfigError::Marshal(err.to_string()))?;
        write_file_0644(path, data.as_bytes())
            .map_err(|err| ConfigError::Write(err.to_string()))?;
    }
    Ok(config)
}

/// Write the template with Go's `0644` creation mode (Viper's template uses
/// `os.WriteFile(..., 0644)`; plain `fs::write` would use `0666 & ~umask`).
#[cfg(unix)]
fn write_file_0644(path: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;

    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o644)
        .open(path)?;
    file.write_all(data)
}

#[cfg(not(unix))]
fn write_file_0644(path: &Path, data: &[u8]) -> std::io::Result<()> {
    std::fs::write(path, data)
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
