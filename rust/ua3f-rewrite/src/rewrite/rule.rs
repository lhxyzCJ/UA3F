//! `rewrite.RuleRewriter`: applies the header, body and URL-redirect rule
//! engines in the Go order (body, header, URL for requests; body, header for
//! responses).

use std::sync::Arc;

use ua3f_core::common::{
    ActionTarget, ActionType, Direction, Metadata, RewriteDecision, Rewriter, Rule,
};
use ua3f_core::config::Config;
use ua3f_core::log::{log_error_with_addr, log_info_with_addr};
use ua3f_core::statistics::Recorder;
use ua3f_rule::action::Direct;
use ua3f_rule::engine::Engine;

pub struct RuleRewriter {
    header_rule_engine: Engine,
    body_rule_engine: Engine,
    url_redirect_engine: Engine,
    #[allow(dead_code)]
    recorder: Option<Arc<Recorder>>,
}

impl RuleRewriter {
    pub fn new(
        cfg: &Config,
        recorder: Option<Arc<Recorder>>,
    ) -> Result<Self, crate::rewrite::RewriteError> {
        let header_rule_engine = Engine::new(
            &cfg.header_rules_json,
            Some(&cfg.header_rules),
            recorder.clone(),
            ActionTarget::Header,
        )?;
        log::info!(
            "Header Rule Engine initialized rules_count={} serve_request={} serve_response={}",
            header_rule_engine.rules_count(),
            header_rule_engine.serve_request(),
            header_rule_engine.serve_response()
        );

        let body_rule_engine = Engine::new(
            &cfg.body_rules_json,
            Some(&cfg.body_rules),
            recorder.clone(),
            ActionTarget::Body,
        )?;
        log::info!(
            "Body Rule Engine initialized rules_count={} serve_request={} serve_response={}",
            body_rule_engine.rules_count(),
            body_rule_engine.serve_request(),
            body_rule_engine.serve_response()
        );

        let url_redirect_engine = Engine::new(
            &cfg.url_redirect_json,
            Some(&cfg.url_redirect_rules),
            recorder.clone(),
            ActionTarget::Url,
        )?;
        log::info!(
            "URL Redirect Rule Engine initialized rules_count={} serve_request={} serve_response={}",
            url_redirect_engine.rules_count(),
            url_redirect_engine.serve_request(),
            url_redirect_engine.serve_response()
        );

        Ok(Self {
            header_rule_engine,
            body_rule_engine,
            url_redirect_engine,
            recorder,
        })
    }

    fn direct_decision() -> RewriteDecision {
        RewriteDecision {
            action: Some(Arc::new(Direct::new(None))),
            ..Default::default()
        }
    }
}

fn is_terminal_request_action(decision: &RewriteDecision) -> bool {
    matches!(
        decision.action.as_ref().map(|action| action.action_type()),
        Some(ActionType::Reject | ActionType::Drop)
    )
}

impl Rewriter for RuleRewriter {
    fn rewrite_request(&self, metadata: &mut Metadata) -> RewriteDecision {
        let ua = metadata.user_agent();
        log_info_with_addr(
            &metadata.src_addr(),
            &metadata.dest_addr(),
            &format!("Original User-Agent: ({ua})"),
        );

        let mut decision = Self::direct_decision();
        let mut index = -1i32;
        loop {
            let (matched, next) = self.body_rule_engine.match_with_rule_index(
                metadata,
                index + 1,
                Direction::Request,
            );
            let Some(rule) = matched else {
                break;
            };
            index = next;
            let action = rule.action();
            decision.action = Some(action.clone());
            match action.execute(metadata) {
                Ok(contine) => {
                    if !contine {
                        break;
                    }
                }
                Err(error) => {
                    log_error_with_addr(
                        &metadata.src_addr(),
                        &metadata.dest_addr(),
                        &format!("decision.Action.Execute: {error}"),
                    );
                    // Go's body stages use the action's `continue` return
                    // value even when it also returned an error.
                    if !action.continue_on_error() {
                        break;
                    }
                }
            }
        }
        if is_terminal_request_action(&decision) {
            return decision;
        }

        decision = Self::direct_decision();
        index = -1;
        loop {
            let (matched, next) = self.header_rule_engine.match_with_rule_index(
                metadata,
                index + 1,
                Direction::Request,
            );
            let Some(rule) = matched else {
                break;
            };
            index = next;
            decision.matched_rule = Some(rule.clone());
            let action = rule.action();
            decision.action = Some(action.clone());
            match action.execute(metadata) {
                Ok(contine) => {
                    if !contine {
                        break;
                    }
                }
                Err(error) => {
                    log_error_with_addr(
                        &metadata.src_addr(),
                        &metadata.dest_addr(),
                        &format!("decision.Action.Execute: {error}"),
                    );
                    return decision;
                }
            }
        }
        if is_terminal_request_action(&decision) {
            return decision;
        }

        decision = Self::direct_decision();
        index = -1;
        loop {
            let (matched, next) = self.url_redirect_engine.match_with_rule_index(
                metadata,
                index + 1,
                Direction::Request,
            );
            let Some(rule) = matched else {
                return decision;
            };
            index = next;
            decision.matched_rule = Some(rule.clone());
            let action = rule.action();
            decision.action = Some(action.clone());
            match action.execute(metadata) {
                Ok(contine) => {
                    if matches!(
                        action.action_type(),
                        ActionType::Redirect302
                            | ActionType::Redirect307
                            | ActionType::RedirectHeader
                    ) {
                        decision.redirect = !contine;
                    }
                    if !contine {
                        break;
                    }
                }
                Err(error) => {
                    log_error_with_addr(
                        &metadata.src_addr(),
                        &metadata.dest_addr(),
                        &format!("decision.Action.Execute: {error}"),
                    );
                    return decision;
                }
            }
        }

        decision
    }

    fn rewrite_response(&self, metadata: &mut Metadata) -> RewriteDecision {
        let mut decision = Self::direct_decision();
        let mut index = -1i32;
        loop {
            let (matched, next) = self.body_rule_engine.match_with_rule_index(
                metadata,
                index + 1,
                Direction::Response,
            );
            let Some(rule) = matched else {
                break;
            };
            index = next;
            let action = rule.action();
            decision.action = Some(action.clone());
            match action.execute(metadata) {
                Ok(contine) => {
                    if !contine {
                        break;
                    }
                }
                Err(error) => {
                    log_error_with_addr(
                        &metadata.src_addr(),
                        &metadata.dest_addr(),
                        &format!("decision.Action.Execute: {error}"),
                    );
                    // Go's body stages use the action's `continue` return
                    // value even when it also returned an error.
                    if !action.continue_on_error() {
                        break;
                    }
                }
            }
        }
        if matches!(
            decision.action.as_ref().map(|action| action.action_type()),
            Some(ActionType::Reject)
        ) {
            return decision;
        }

        decision = Self::direct_decision();
        index = -1;
        loop {
            let (matched, next) = self.header_rule_engine.match_with_rule_index(
                metadata,
                index + 1,
                Direction::Response,
            );
            let Some(rule) = matched else {
                if let Some(action) = &decision.action {
                    let _ = action.execute(metadata);
                }
                return decision;
            };
            index = next;
            decision.matched_rule = Some(rule.clone());
            let action = rule.action();
            decision.action = Some(action.clone());
            match action.execute(metadata) {
                Ok(contine) => {
                    if !contine {
                        break;
                    }
                }
                Err(error) => {
                    log_error_with_addr(
                        &metadata.src_addr(),
                        &metadata.dest_addr(),
                        &format!("decision.Action.Execute: {error}"),
                    );
                    return decision;
                }
            }
        }

        decision
    }

    fn serve_request(&self) -> bool {
        self.header_rule_engine.serve_request() || self.body_rule_engine.serve_request()
    }

    fn serve_response(&self) -> bool {
        self.header_rule_engine.serve_response() || self.body_rule_engine.serve_response()
    }

    fn header_rules(&self) -> Vec<Arc<dyn Rule>> {
        self.header_rule_engine.rules()
    }

    fn body_rules(&self) -> Vec<Arc<dyn Rule>> {
        self.body_rule_engine.rules()
    }

    fn redirect_rules(&self) -> Vec<Arc<dyn Rule>> {
        self.url_redirect_engine.rules()
    }
}
