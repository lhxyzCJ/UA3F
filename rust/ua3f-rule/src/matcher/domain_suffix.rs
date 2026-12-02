//! `match.DomainSuffix`: the request host ends with a domain suffix.

use std::sync::Arc;

use ua3f_core::common::{Action, ActionTarget, Metadata, Rule, RuleType};
use ua3f_core::config;
use ua3f_core::statistics::Recorder;

pub struct DomainSuffix {
    action: Arc<dyn Action>,
    domain_suffix: String,
}

impl DomainSuffix {
    pub fn new(
        rule: &config::Rule,
        recorder: Option<Arc<Recorder>>,
        target: ActionTarget,
    ) -> Option<Arc<dyn Rule>> {
        let action = super::new_action(rule, recorder, target)?;
        Some(Arc::new(Self {
            action,
            domain_suffix: rule.match_value.clone(),
        }))
    }
}

impl Rule for DomainSuffix {
    fn rule_type(&self) -> RuleType {
        RuleType::DomainSuffix
    }

    fn matches(&self, metadata: &mut Metadata) -> bool {
        metadata.host().ends_with(&self.domain_suffix)
    }

    fn action(&self) -> Arc<dyn Action> {
        self.action.clone()
    }

    fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "type": self.rule_type().as_str(),
            "domain_suffix": self.domain_suffix,
            "action": self.action.to_json(),
        })
    }
}
