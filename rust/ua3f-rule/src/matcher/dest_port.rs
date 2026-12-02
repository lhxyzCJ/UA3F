//! `match.DestPort`: the request destination port equals a value.

use std::sync::Arc;

use ua3f_core::common::{Action, ActionTarget, Metadata, Rule, RuleType};
use ua3f_core::config;
use ua3f_core::statistics::Recorder;

pub struct DestPort {
    action: Arc<dyn Action>,
    port: String,
}

impl DestPort {
    pub fn new(
        rule: &config::Rule,
        recorder: Option<Arc<Recorder>>,
        target: ActionTarget,
    ) -> Option<Arc<dyn Rule>> {
        let action = super::new_action(rule, recorder, target)?;
        Some(Arc::new(Self {
            action,
            port: rule.match_value.clone(),
        }))
    }
}

impl Rule for DestPort {
    fn rule_type(&self) -> RuleType {
        RuleType::DestPort
    }

    fn matches(&self, metadata: &mut Metadata) -> bool {
        metadata.dest_port() == self.port
    }

    fn action(&self) -> Arc<dyn Action> {
        self.action.clone()
    }

    fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "type": self.rule_type().as_str(),
            "port": self.port,
            "action": self.action.to_json(),
        })
    }
}
