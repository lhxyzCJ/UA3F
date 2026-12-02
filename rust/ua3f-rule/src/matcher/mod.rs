//! Port of `internal/rule/match/`: the rule matchers.
#![allow(clippy::new_ret_no_self)]
//!
//! Each matcher owns the action the rule applies and decides whether the rule
//! matches the request metadata. The constructors mirror the Go `New...`
//! functions: they build the action first and return `None` when it cannot be
//! built (the Go code logs and returns a nil rule).

pub mod dest_port;
pub mod domain;
pub mod domain_keyword;
pub mod domain_set;
pub mod domain_suffix;
pub mod final_rule;
pub mod header_keyword;
pub mod header_regex;
pub mod ip_cidr;
pub mod ip_network;
pub mod url;

use std::sync::Arc;

use ua3f_core::common::{Action, ActionTarget, Rule, RuleType};
use ua3f_core::config;
use ua3f_core::statistics::Recorder;

pub use dest_port::DestPort;
pub use domain::Domain;
pub use domain_keyword::DomainKeyword;
pub use domain_set::DomainSet;
pub use domain_suffix::DomainSuffix;
pub use final_rule::Final;
pub use header_keyword::HeaderKeyword;
pub use header_regex::HeaderRegex;
pub use ip_cidr::{IpCidr, SrcIp};
pub use ip_network::IpNetwork;
pub use url::UrlRegex;

/// Builds the action a rule applies for the given target
/// (`action.NewHeaderAction` / `NewBodyAction` / `NewURLAction`).
fn new_action(
    rule: &config::Rule,
    recorder: Option<Arc<Recorder>>,
    target: ActionTarget,
) -> Option<Arc<dyn Action>> {
    let action = match target {
        ActionTarget::Header => crate::action::new_header_action(rule, recorder),
        ActionTarget::Body => crate::action::new_body_action(rule, recorder),
        ActionTarget::Url => crate::action::new_url_action(rule, recorder),
    };
    action.map(Arc::from)
}

/// Builds the matcher for a rule (`match.New...`); `None` for an unsupported
/// type or an action that cannot be built.
pub fn new_rule(
    rule: &config::Rule,
    recorder: Option<Arc<Recorder>>,
    target: ActionTarget,
) -> Option<Arc<dyn Rule>> {
    match RuleType::parse(&rule.rule_type)? {
        RuleType::HeaderKeyword => HeaderKeyword::new(rule, recorder, target),
        RuleType::HeaderRegex => HeaderRegex::new(rule, recorder, target),
        RuleType::IpCidr => IpCidr::new(rule, recorder, target),
        RuleType::SrcIp => SrcIp::new(rule, recorder, target),
        RuleType::DestPort => DestPort::new(rule, recorder, target),
        RuleType::Domain => Domain::new(rule, recorder, target),
        RuleType::DomainKeyword => DomainKeyword::new(rule, recorder, target),
        RuleType::DomainSuffix => DomainSuffix::new(rule, recorder, target),
        RuleType::DomainSet => DomainSet::new(rule, recorder, target),
        RuleType::UrlRegex => UrlRegex::new(rule, recorder, target),
        RuleType::Final => Final::new(rule, recorder, target),
    }
}
