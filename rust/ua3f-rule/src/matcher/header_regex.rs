//! `match.HeaderRegex`: a request header matches a case-insensitive regex
//! (`regexp2.Compile("(?i)"+pattern)`).

use std::sync::Arc;

use ua3f_core::common::metadata::header_value_to_string;
use ua3f_core::common::{Action, ActionTarget, Metadata, Rule, RuleType};
use ua3f_core::config;
use ua3f_core::statistics::Recorder;

use crate::regex::CompiledRegex;

pub struct HeaderRegex {
    action: Arc<dyn Action>,
    regex: Option<CompiledRegex>,
    header: String,
}

impl HeaderRegex {
    pub fn new(
        rule: &config::Rule,
        recorder: Option<Arc<Recorder>>,
        target: ActionTarget,
    ) -> Option<Arc<dyn Rule>> {
        let action = super::new_action(rule, recorder, target)?;
        let regex = match crate::regex::compile_case_insensitive(&rule.match_value) {
            Ok(regex) => Some(regex),
            Err(error) => {
                log::error!("regexp2.Compile error={error}");
                None
            }
        };
        Some(Arc::new(Self {
            action,
            regex,
            header: rule.match_header.clone(),
        }))
    }
}

impl Rule for HeaderRegex {
    fn rule_type(&self) -> RuleType {
        RuleType::HeaderRegex
    }

    fn matches(&self, metadata: &mut Metadata) -> bool {
        let Some(regex) = &self.regex else {
            return false;
        };
        let Some(request) = metadata.request.as_ref() else {
            return false;
        };
        let header = request
            .headers
            .get(self.header.as_str())
            .map(header_value_to_string)
            .unwrap_or_default();
        regex.is_match(&header).unwrap_or(false)
    }

    fn action(&self) -> Arc<dyn Action> {
        self.action.clone()
    }

    fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "type": self.rule_type().as_str(),
            "header": self.header,
            "regex": self.regex.as_ref().map(|regex| regex.as_str()).unwrap_or_default(),
            "action": self.action.to_json(),
        })
    }
}
