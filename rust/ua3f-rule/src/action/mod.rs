//! Port of `internal/rule/action/`: the action constructors and the
//! stateless actions (`DIRECT`, `DROP`, `REJECT`).

pub mod body;
pub mod header;
pub mod redirect;

mod direct;
mod drop;
mod reject;

pub use body::replace_regex::ReplaceRegex as BodyReplaceRegex;
pub use direct::Direct;
pub use drop::Drop;
pub use header::add::Add as HeaderAdd;
pub use header::delete::Delete as HeaderDelete;
pub use header::replace::Replace as HeaderReplace;
pub use header::replace_regex::ReplaceRegex as HeaderReplaceRegex;
pub use redirect::{Redirect302, Redirect307, RedirectHeader};
pub use reject::Reject;

use std::sync::Arc;

use ua3f_core::common::{Action, ActionType, Direction};
use ua3f_core::config;
use ua3f_core::statistics::Recorder;

/// Errors an action returns where the Go code returns `fmt.Errorf`.
#[derive(Debug, thiserror::Error)]
pub enum ActionError {
    #[error("request is nil")]
    RequestNil,
    #[error("response is nil")]
    ResponseNil,
    #[error("unknown direction {0}")]
    UnknownDirection(String),
    #[error("invalid header name: {0}")]
    HeaderName(#[from] http::header::InvalidHeaderName),
    #[error("invalid header value: {0}")]
    HeaderValue(#[from] http::header::InvalidHeaderValue),
}

/// The direction a rule asks for; an empty `rewrite-direction` means request.
fn rule_direction(rule: &config::Rule) -> Direction {
    if rule.rewrite_direction.is_empty() {
        Direction::Request
    } else {
        Direction::parse(&rule.rewrite_direction).unwrap_or(Direction::Request)
    }
}

/// The direction exactly as the Go code switches on it (`""` is not a match).
fn explicit_direction(rule: &config::Rule) -> Option<Direction> {
    match rule.rewrite_direction.as_str() {
        "REQUEST" => Some(Direction::Request),
        "RESPONSE" => Some(Direction::Response),
        "DUAL" | "BOTH" => Some(Direction::Dual),
        _ => None,
    }
}

/// `action.NewHeaderAction`.
pub fn new_header_action(
    rule: &config::Rule,
    recorder: Option<Arc<Recorder>>,
) -> Option<Box<dyn Action>> {
    let action_type = ActionType::parse(&rule.action)?;
    let direction = rule_direction(rule);

    Some(match action_type {
        ActionType::Direct => Box::new(Direct::new(recorder)),
        ActionType::Reject => match explicit_direction(rule)? {
            Direction::Request => Box::new(Reject::new(recorder, Direction::Request)),
            Direction::Response => Box::new(Reject::new(recorder, Direction::Response)),
            Direction::Dual => return None,
        },
        ActionType::Drop => match explicit_direction(rule)? {
            Direction::Request => Box::new(Drop::new(recorder, Direction::Request)),
            Direction::Response => Box::new(Drop::new(recorder, Direction::Response)),
            Direction::Dual => return None,
        },
        ActionType::Delete => Box::new(HeaderDelete::new(
            recorder,
            rule.rewrite_header.clone(),
            rule.continue_,
            direction,
        )),
        ActionType::Add => Box::new(HeaderAdd::new(
            recorder,
            rule.rewrite_header.clone(),
            rule.rewrite_value.clone(),
            rule.continue_,
            direction,
        )),
        ActionType::Replace => Box::new(HeaderReplace::new(
            recorder,
            rule.rewrite_header.clone(),
            rule.rewrite_value.clone(),
            rule.continue_,
            direction,
        )),
        ActionType::ReplaceRegex => Box::new(HeaderReplaceRegex::new(
            recorder,
            rule.rewrite_header.clone(),
            &rule.rewrite_regex,
            rule.rewrite_value.clone(),
            rule.continue_,
            direction,
        )?),
        _ => return None,
    })
}

/// `action.NewBodyAction`.
pub fn new_body_action(
    rule: &config::Rule,
    recorder: Option<Arc<Recorder>>,
) -> Option<Box<dyn Action>> {
    let action_type = ActionType::parse(&rule.action)?;
    let direction = rule_direction(rule);

    Some(match action_type {
        ActionType::Direct => Box::new(Direct::new(recorder)),
        ActionType::Reject => match explicit_direction(rule)? {
            Direction::Request => Box::new(Reject::new(recorder, Direction::Request)),
            Direction::Response => Box::new(Reject::new(recorder, Direction::Response)),
            Direction::Dual => return None,
        },
        ActionType::Drop => match explicit_direction(rule)? {
            Direction::Request => Box::new(Drop::new(recorder, Direction::Request)),
            Direction::Response => Box::new(Drop::new(recorder, Direction::Response)),
            Direction::Dual => return None,
        },
        ActionType::ReplaceRegex => Box::new(BodyReplaceRegex::new(
            recorder,
            &rule.rewrite_regex,
            rule.rewrite_value.clone(),
            rule.continue_,
            direction,
        )?),
        _ => return None,
    })
}

/// `action.NewURLAction`.
pub fn new_url_action(
    rule: &config::Rule,
    recorder: Option<Arc<Recorder>>,
) -> Option<Box<dyn Action>> {
    Some(match ActionType::parse(&rule.action)? {
        ActionType::Direct => Box::new(Direct::new(recorder)),
        ActionType::Redirect302 => {
            Box::new(Redirect302::new(&rule.rewrite_regex, &rule.rewrite_value)?)
        }
        ActionType::Redirect307 => {
            Box::new(Redirect307::new(&rule.rewrite_regex, &rule.rewrite_value)?)
        }
        ActionType::RedirectHeader => Box::new(RedirectHeader::new(
            &rule.rewrite_regex,
            &rule.rewrite_value,
        )?),
        _ => return None,
    })
}
