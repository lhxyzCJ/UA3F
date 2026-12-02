//! `match.HeaderKeyword`: a request header contains a keyword
//! (case-insensitive).

use std::sync::Arc;

use ua3f_core::common::{Action, ActionTarget, Metadata, Rule, RuleType};
use ua3f_core::config;
use ua3f_core::statistics::Recorder;

pub struct HeaderKeyword {
    action: Arc<dyn Action>,
    header: String,
    keyword: String,
}

impl HeaderKeyword {
    pub fn new(
        rule: &config::Rule,
        recorder: Option<Arc<Recorder>>,
        target: ActionTarget,
    ) -> Option<Arc<dyn Rule>> {
        let action = super::new_action(rule, recorder, target)?;
        Some(Arc::new(Self {
            action,
            header: rule.match_header.clone(),
            keyword: rule.match_value.to_lowercase(),
        }))
    }
}

impl Rule for HeaderKeyword {
    fn rule_type(&self) -> RuleType {
        RuleType::HeaderKeyword
    }

    fn matches(&self, metadata: &mut Metadata) -> bool {
        let Some(request) = metadata.request.as_ref() else {
            return false;
        };
        let header = request
            .headers
            .get(self.header.as_str())
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default();
        header.to_lowercase().contains(&self.keyword)
    }

    fn action(&self) -> Arc<dyn Action> {
        self.action.clone()
    }

    fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "type": self.rule_type().as_str(),
            "header": self.header,
            "keyword": self.keyword,
            "action": self.action.to_json(),
        })
    }
}
