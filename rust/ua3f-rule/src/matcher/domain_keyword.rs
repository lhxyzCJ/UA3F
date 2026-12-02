//! `match.DomainKeyword`: the request host contains a keyword.

use std::sync::Arc;

use ua3f_core::common::{Action, ActionTarget, Metadata, Rule, RuleType};
use ua3f_core::config;
use ua3f_core::statistics::Recorder;

pub struct DomainKeyword {
    action: Arc<dyn Action>,
    domain_keyword: String,
}

impl DomainKeyword {
    pub fn new(
        rule: &config::Rule,
        recorder: Option<Arc<Recorder>>,
        target: ActionTarget,
    ) -> Option<Arc<dyn Rule>> {
        let action = super::new_action(rule, recorder, target)?;
        Some(Arc::new(Self {
            action,
            domain_keyword: rule.match_value.clone(),
        }))
    }
}

impl Rule for DomainKeyword {
    fn rule_type(&self) -> RuleType {
        RuleType::DomainKeyword
    }

    fn matches(&self, metadata: &mut Metadata) -> bool {
        metadata.host().contains(&self.domain_keyword)
    }

    fn action(&self) -> Arc<dyn Action> {
        self.action.clone()
    }

    fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "type": self.rule_type().as_str(),
            "domain_keyword": self.domain_keyword,
            "action": self.action.to_json(),
        })
    }
}
