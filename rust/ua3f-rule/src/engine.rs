//! Port of `internal/rule/engine.go`: the rule engine.

use std::sync::Arc;

use ua3f_core::common::{ActionTarget, Direction, Metadata, Rule};
use ua3f_core::config;
use ua3f_core::statistics::Recorder;

use crate::matcher;

/// Errors `NewEngine` can return.
#[derive(Debug, thiserror::Error)]
pub enum EngineError {
    #[error("failed to parse rules JSON: {0}")]
    RulesJson(#[from] serde_json::Error),
}

/// The rule engine (`rule.Engine`).
pub struct Engine {
    rules: Vec<Arc<dyn Rule>>,
    serve_request: bool,
    serve_response: bool,
}

impl Engine {
    /// Builds the engine from a rule set or a JSON rule list.
    pub fn new(
        rules_json: &str,
        rule_set: Option<&[config::Rule]>,
        recorder: Option<Arc<Recorder>>,
        target: ActionTarget,
    ) -> Result<Self, EngineError> {
        let mut rules: Vec<Arc<dyn Rule>> = Vec::new();

        match rule_set {
            Some(rule_set) if !rule_set.is_empty() => {
                for rule in rule_set {
                    push_rule(&mut rules, rule, recorder.clone(), target);
                }
            }
            _ => {
                if rules_json.is_empty() {
                    return Ok(Self {
                        rules,
                        serve_request: false,
                        serve_response: false,
                    });
                }
                let rule_set: Vec<config::Rule> = serde_json::from_str(rules_json)?;
                for rule in &rule_set {
                    push_rule(&mut rules, rule, recorder.clone(), target);
                }
            }
        }

        let mut serve_request = false;
        let mut serve_response = false;
        for rule in &rules {
            match rule.action().direction() {
                Direction::Request => serve_request = true,
                Direction::Response => serve_response = true,
                Direction::Dual => {}
            }
        }

        Ok(Self {
            rules,
            serve_request,
            serve_response,
        })
    }

    /// `Engine.MatchWithRuleIndex`.
    pub fn match_with_rule_index(
        &self,
        metadata: &mut Metadata,
        start_index: i32,
        direction: Direction,
    ) -> (Option<Arc<dyn Rule>>, i32) {
        if start_index < 0 || start_index as usize >= self.rules.len() {
            return (None, -1);
        }

        for (index, rule) in self
            .rules
            .iter()
            .enumerate()
            .skip(start_index as usize)
        {
            let rule_direction = rule.action().direction();
            if rule_direction != Direction::Dual && rule_direction != direction {
                continue;
            }
            if rule.matches(metadata) {
                log::info!("Rule matched rule_type={}", rule.rule_type());
                return (Some(Arc::clone(rule)), index as i32);
            }
        }

        log::debug!("No rule matched");
        (None, -1)
    }

    pub fn rules_count(&self) -> usize {
        self.rules.len()
    }

    /// The engine's rules (`Engine.Rules`).
    pub fn rules(&self) -> Vec<Arc<dyn Rule>> {
        self.rules.clone()
    }

    pub fn serve_request(&self) -> bool {
        self.serve_request
    }

    pub fn serve_response(&self) -> bool {
        self.serve_response
    }
}

fn push_rule(
    rules: &mut Vec<Arc<dyn Rule>>,
    rule: &config::Rule,
    recorder: Option<Arc<Recorder>>,
    target: ActionTarget,
) {
    if rule.enabled == Some(false) {
        return;
    }

    if let Err(error) = config::validate_rule(rule) {
        log::warn!("Invalid rule error={error}");
        return;
    }

    match matcher::new_rule(rule, recorder, target) {
        Some(rule) => rules.push(rule),
        None => log::warn!("Unsupported rule type={}", rule.rule_type),
    }
}
