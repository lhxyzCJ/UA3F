//! `match.final`: always matches; the fallback rule.

use std::sync::Arc;

use ua3f_core::common::{Action, ActionTarget, Metadata, Rule, RuleType};
use ua3f_core::config;
use ua3f_core::statistics::Recorder;

pub struct Final {
    action: Arc<dyn Action>,
}

impl Final {
    pub fn new(
        rule: &config::Rule,
        recorder: Option<Arc<Recorder>>,
        target: ActionTarget,
    ) -> Option<Arc<dyn Rule>> {
        let action = super::new_action(rule, recorder, target)?;
        Some(Arc::new(Self { action }))
    }
}

impl Rule for Final {
    fn rule_type(&self) -> RuleType {
        RuleType::Final
    }

    fn matches(&self, _metadata: &mut Metadata) -> bool {
        true
    }

    fn action(&self) -> Arc<dyn Action> {
        self.action.clone()
    }

    fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "type": self.rule_type().as_str(),
            "action": self.action.to_json(),
        })
    }
}
