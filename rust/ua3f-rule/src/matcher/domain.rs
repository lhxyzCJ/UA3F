//! `match.Domain`: the request host equals a domain.

use std::sync::Arc;

use ua3f_core::common::{Action, ActionTarget, Metadata, Rule, RuleType};
use ua3f_core::config;
use ua3f_core::statistics::Recorder;

pub struct Domain {
    action: Arc<dyn Action>,
    domain: String,
}

impl Domain {
    pub fn new(
        rule: &config::Rule,
        recorder: Option<Arc<Recorder>>,
        target: ActionTarget,
    ) -> Option<Arc<dyn Rule>> {
        let action = super::new_action(rule, recorder, target)?;
        Some(Arc::new(Self {
            action,
            domain: rule.match_value.clone(),
        }))
    }
}

impl Rule for Domain {
    fn rule_type(&self) -> RuleType {
        RuleType::Domain
    }

    fn matches(&self, metadata: &mut Metadata) -> bool {
        metadata.host() == self.domain
    }

    fn action(&self) -> Arc<dyn Action> {
        self.action.clone()
    }

    fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "type": self.rule_type().as_str(),
            "domain": self.domain,
            "action": self.action.to_json(),
        })
    }
}
