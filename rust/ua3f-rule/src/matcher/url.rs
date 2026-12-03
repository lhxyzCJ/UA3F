//! `match.URLRegex`: the request URL matches a case-sensitive regex.

use std::sync::Arc;

use ua3f_core::common::{Action, ActionTarget, Metadata, Rule, RuleType};
use ua3f_core::config;
use ua3f_core::statistics::Recorder;

use crate::regex::{compile_source, CompiledRegex};

pub struct UrlRegex {
    action: Arc<dyn Action>,
    regex: Option<CompiledRegex>,
}

impl UrlRegex {
    pub fn new(
        rule: &config::Rule,
        recorder: Option<Arc<Recorder>>,
        target: ActionTarget,
    ) -> Option<Arc<dyn Rule>> {
        let action = super::new_action(rule, recorder, target)?;
        let regex = match compile_source(&rule.match_value) {
            Ok(regex) => Some(regex),
            Err(error) => {
                log::error!("regexp2.Compile error={error}");
                None
            }
        };
        Some(Arc::new(Self { action, regex }))
    }
}

impl Rule for UrlRegex {
    fn rule_type(&self) -> RuleType {
        RuleType::UrlRegex
    }

    fn matches(&self, metadata: &mut Metadata) -> bool {
        let Some(regex) = &self.regex else {
            return false;
        };
        regex.is_match(&metadata.url()).unwrap_or(false)
    }

    fn action(&self) -> Arc<dyn Action> {
        self.action.clone()
    }

    fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "type": self.rule_type().as_str(),
            "url_regex": self.regex.as_ref().map(|regex| regex.as_str()).unwrap_or_default(),
            "action": self.action.to_json(),
        })
    }
}
