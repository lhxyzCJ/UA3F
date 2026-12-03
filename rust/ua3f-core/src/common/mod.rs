//! Port of `internal/common/`.
//!
//! Shared data structures (metadata, packets, frames, connection links) and
//! the interfaces the rule engine, rewriters and servers implement.

pub mod connlink;
pub mod frame;
pub mod http1;
pub mod metadata;
pub mod packet;
pub mod wire;

use std::fmt;
use std::sync::Arc;

use thiserror::Error;

pub use connlink::{socket_cookie, ConnLink, ConnStream, ConnWriter, TcpConn};
pub use frame::{FragmentConfig, Frame};
pub use http1::{
    read_request, read_response, serialize_response, serialize_response_with_framing,
    write_request, write_response, Http1Error, Http1Reader, ResponseFraming,
};
pub use metadata::{decode_body, encode_body, HttpRequest, HttpResponse, Metadata};
pub use packet::{NfAttribute, Packet, PacketError};

use crate::config::Config;

/// Boxed error used across the ported interfaces.
pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// Errors a [`Server`] can return.
#[derive(Debug, Error)]
pub enum ServerError {
    #[error("{0}")]
    Message(String),

    #[error(transparent)]
    Io(#[from] std::io::Error),
}

/// Rule match kinds (`common.RuleType`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RuleType {
    HeaderKeyword,
    HeaderRegex,
    IpCidr,
    SrcIp,
    DestPort,
    Domain,
    DomainKeyword,
    DomainSuffix,
    DomainSet,
    UrlRegex,
    Final,
}

impl RuleType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::HeaderKeyword => "HEADER-KEYWORD",
            Self::HeaderRegex => "HEADER-REGEX",
            Self::IpCidr => "IP-CIDR",
            Self::SrcIp => "SRC-IP",
            Self::DestPort => "DEST-PORT",
            Self::Domain => "DOMAIN",
            Self::DomainKeyword => "DOMAIN-KEYWORD",
            Self::DomainSuffix => "DOMAIN-SUFFIX",
            Self::DomainSet => "DOMAIN-SET",
            Self::UrlRegex => "URL-REGEX",
            Self::Final => "FINAL",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        Some(match value.to_ascii_uppercase().as_str() {
            "HEADER-KEYWORD" => Self::HeaderKeyword,
            "HEADER-REGEX" => Self::HeaderRegex,
            "IP-CIDR" => Self::IpCidr,
            "SRC-IP" => Self::SrcIp,
            "DEST-PORT" => Self::DestPort,
            "DOMAIN" => Self::Domain,
            "DOMAIN-KEYWORD" => Self::DomainKeyword,
            "DOMAIN-SUFFIX" => Self::DomainSuffix,
            "DOMAIN-SET" => Self::DomainSet,
            "URL-REGEX" => Self::UrlRegex,
            "FINAL" => Self::Final,
            _ => return None,
        })
    }
}

impl fmt::Display for RuleType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Rule actions (`common.ActionType`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ActionType {
    Replace,
    ReplaceRegex,
    Delete,
    Add,
    Direct,
    Reject,
    Drop,
    Redirect302,
    Redirect307,
    RedirectHeader,
}

impl ActionType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Replace => "REPLACE",
            Self::ReplaceRegex => "REPLACE-REGEX",
            Self::Delete => "DELETE",
            Self::Add => "ADD",
            Self::Direct => "DIRECT",
            Self::Reject => "REJECT",
            Self::Drop => "DROP",
            Self::Redirect302 => "REDIRECT-302",
            Self::Redirect307 => "REDIRECT-307",
            Self::RedirectHeader => "REDIRECT-HEADER",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        Some(match value.to_ascii_uppercase().as_str() {
            "REPLACE" => Self::Replace,
            "REPLACE-REGEX" => Self::ReplaceRegex,
            "DELETE" => Self::Delete,
            "ADD" => Self::Add,
            "DIRECT" => Self::Direct,
            "REJECT" => Self::Reject,
            "DROP" => Self::Drop,
            "REDIRECT-302" => Self::Redirect302,
            "REDIRECT-307" => Self::Redirect307,
            "REDIRECT-HEADER" => Self::RedirectHeader,
            _ => return None,
        })
    }
}

impl fmt::Display for ActionType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What part of a request/response an action targets (`common.ActionTarget`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ActionTarget {
    Header,
    Body,
    Url,
}

impl ActionTarget {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Header => "HEADER",
            Self::Body => "BODY",
            Self::Url => "URL",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        Some(match value.to_ascii_uppercase().as_str() {
            "HEADER" => Self::Header,
            "BODY" => Self::Body,
            "URL" => Self::Url,
            _ => return None,
        })
    }
}

/// Rewrite direction (`common.Direction`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Direction {
    #[default]
    Dual,
    Request,
    Response,
}

impl Direction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Dual => "DUAL",
            Self::Request => "REQUEST",
            Self::Response => "RESPONSE",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        Some(match value.to_ascii_uppercase().as_str() {
            "DUAL" | "BOTH" | "" => Self::Dual,
            "REQUEST" => Self::Request,
            "RESPONSE" => Self::Response,
            _ => return None,
        })
    }
}

impl fmt::Display for Direction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Outcome of one rewrite pass (`common.RewriteDecision`).
#[derive(Default)]
pub struct RewriteDecision {
    pub action: Option<Arc<dyn Action>>,
    pub matched_rule: Option<Arc<dyn Rule>>,
    pub need_cache: bool,
    pub need_skip: bool,
    /// URL redirect (`Redirect`).
    pub redirect: bool,
    /// NFQUEUE: the packet was modified.
    pub modified: bool,
    /// NFQUEUE: a User-Agent was found.
    pub has_ua: bool,
}

impl fmt::Debug for RewriteDecision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RewriteDecision")
            .field(
                "action",
                &self.action.as_ref().map(|action| action.action_type()),
            )
            .field(
                "matched_rule",
                &self.matched_rule.as_ref().map(|rule| rule.rule_type()),
            )
            .field("need_cache", &self.need_cache)
            .field("need_skip", &self.need_skip)
            .field("redirect", &self.redirect)
            .field("modified", &self.modified)
            .field("has_ua", &self.has_ua)
            .finish()
    }
}

/// Port of the `common.Server` interface.
pub trait Server: Send {
    fn start(&mut self) -> Result<(), ServerError>;
    fn close(&mut self) -> Result<(), ServerError>;
    fn restart(&mut self, cfg: &Config) -> Result<Box<dyn Server>, ServerError>;
    fn rewriter(&self) -> Option<Arc<dyn Rewriter>>;
}

/// Port of the `common.Rewriter` interface.
/// A component the API can restart with a reloaded config (Go's
/// `desync.Server.Restart` / `netlink.Server.Restart`).
pub trait Restartable: Send {
    fn restart(&mut self, cfg: &Config) -> Result<Box<dyn Restartable>, ServerError>;
    fn close(&mut self) -> Result<(), ServerError>;
}

pub trait Rewriter: Send + Sync {
    fn rewrite_request(&self, metadata: &mut Metadata) -> RewriteDecision;
    fn rewrite_response(&self, metadata: &mut Metadata) -> RewriteDecision;
    fn serve_request(&self) -> bool;
    fn serve_response(&self) -> bool;
    fn header_rules(&self) -> Vec<Arc<dyn Rule>>;
    fn body_rules(&self) -> Vec<Arc<dyn Rule>>;
    fn redirect_rules(&self) -> Vec<Arc<dyn Rule>>;
}

/// Port of the `common.Rule` interface.
pub trait Rule: Send + Sync {
    fn rule_type(&self) -> RuleType;

    /// The `MarshalJSON` shape of the Go matcher (used by the API `/rules`
    /// endpoints). Defaults to `null` until a ported matcher overrides it.
    fn to_json(&self) -> serde_json::Value {
        serde_json::Value::Null
    }
    fn matches(&self, metadata: &mut Metadata) -> bool;
    fn action(&self) -> Arc<dyn Action>;
}

/// Port of the `common.Action` interface.
pub trait Action: Send + Sync {
    fn action_type(&self) -> ActionType;

    /// The `MarshalJSON` shape of the Go action (used by the API `/rules`
    /// endpoints). Defaults to `null` until a ported action overrides it.
    fn to_json(&self) -> serde_json::Value {
        serde_json::Value::Null
    }
    fn execute(&self, metadata: &mut Metadata) -> Result<bool, BoxError>;
    fn direction(&self) -> Direction;

    /// The configured `continue` flag Go actions return alongside an error
    /// (`(r.contine, err)`). Rust's `Result` only carries the error, so error
    /// paths that Go continues (the body stages) consult this accessor.
    fn continue_on_error(&self) -> bool {
        false
    }
}
