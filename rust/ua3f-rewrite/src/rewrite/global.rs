//! `rewrite.GlobalRewriter`: rewrites the User-Agent globally, honoring the
//! regex filter and the whitelist.

use std::sync::Arc;

use ua3f_core::common::{Action, Direction, Metadata, RewriteDecision, Rewriter, Rule};
use ua3f_core::config::Config;
use ua3f_core::log::{log_debug_with_addr, log_error_with_addr, log_info_with_addr};
use ua3f_core::statistics::Recorder;
use ua3f_rule::action::{Direct, HeaderReplace, HeaderReplaceRegex};
use ua3f_rule::regex::{compile_case_insensitive, CompiledRegex};

/// The User-Agents that are never rewritten (Go `NewGlobalRewriter`).
const WHITELIST: [&str; 5] = [
    "MicroMessenger Client",
    "Bilibili Freedoooooom/MarkII",
    "Valve/Steam HTTP Client 1.0",
    "Go-http-client/1.1",
    "ByteDancePcdn",
];

pub struct GlobalRewriter {
    direct_action: Arc<dyn Action>,
    rewrite_action: Arc<dyn Action>,
    ua_regex: Option<CompiledRegex>,
    #[allow(dead_code)]
    user_agent: String,
    whitelist: Vec<String>,
    #[allow(dead_code)]
    partial_replace: bool,
}

impl GlobalRewriter {
    pub fn new(
        cfg: &Config,
        recorder: Option<Arc<Recorder>>,
    ) -> Result<Self, crate::rewrite::RewriteError> {
        let ua_regex = if cfg.user_agent_regex.is_empty() {
            None
        } else {
            Some(compile_case_insensitive(&cfg.user_agent_regex)?)
        };

        let action: Box<dyn Action> =
            if cfg.user_agent_partial_replace && !cfg.user_agent_regex.is_empty() {
                Box::new(
                    HeaderReplaceRegex::new(
                        recorder,
                        "User-Agent",
                        &cfg.user_agent_regex,
                        &cfg.user_agent,
                        false,
                        Direction::Request,
                    )
                    .ok_or(crate::rewrite::RewriteError::Action)?,
                )
            } else {
                Box::new(HeaderReplace::new(
                    recorder,
                    "User-Agent",
                    &cfg.user_agent,
                    false,
                    Direction::Request,
                ))
            };
        let rewrite_action: Arc<dyn Action> = Arc::from(action);

        Ok(Self {
            direct_action: Arc::new(Direct::new(None)),
            rewrite_action,
            ua_regex,
            user_agent: cfg.user_agent.clone(),
            whitelist: WHITELIST.iter().map(|value| value.to_string()).collect(),
            partial_replace: cfg.user_agent_partial_replace,
        })
    }

    fn in_whitelist(&self, user_agent: &str) -> bool {
        self.whitelist
            .iter()
            .any(|candidate| candidate == user_agent)
    }

    fn decide(&self, metadata: &mut Metadata, ua: &str) -> RewriteDecision {
        let mut decision = RewriteDecision {
            action: Some(self.direct_action.clone()),
            ..Default::default()
        };

        if ua.is_empty() {
            return decision;
        }

        if self.in_whitelist(ua) {
            decision.need_cache = true;
            if ua == "Valve/Steam HTTP Client 1.0" {
                decision.need_skip = true;
            }
            log_info_with_addr(
                &metadata.src_addr(),
                &metadata.dest_addr(),
                &format!("Hit User-Agent whitelist: {ua}, add to cache"),
            );
            return decision;
        }

        let Some(regex) = &self.ua_regex else {
            decision.action = Some(self.rewrite_action.clone());
            return decision;
        };

        let matches = match regex.is_match(ua) {
            Ok(matches) => matches,
            Err(error) => {
                log_error_with_addr(
                    &metadata.src_addr(),
                    &metadata.dest_addr(),
                    &format!("r.uaRegex.MatchString: {error}"),
                );
                true
            }
        };

        if !matches {
            log_debug_with_addr(
                &metadata.src_addr(),
                &metadata.dest_addr(),
                &format!("Not hit User-Agent regex: {ua}"),
            );
            return decision;
        }

        decision.action = Some(self.rewrite_action.clone());
        decision
    }
}

impl Rewriter for GlobalRewriter {
    fn rewrite_request(&self, metadata: &mut Metadata) -> RewriteDecision {
        let ua = metadata.user_agent();
        log_info_with_addr(
            &metadata.src_addr(),
            &metadata.dest_addr(),
            &format!("Original User-Agent: ({ua})"),
        );

        let decision = self.decide(metadata, &ua);

        if let Some(action) = &decision.action {
            if let Err(error) = action.execute(metadata) {
                log_error_with_addr(
                    &metadata.src_addr(),
                    &metadata.dest_addr(),
                    &format!("decision.Action.Execute: {error}"),
                );
            }
            log_info_with_addr(
                &metadata.src_addr(),
                &metadata.dest_addr(),
                &format!(
                    "Rewrite decision: Action={}, NeedCache={}, NeedSkip={}",
                    action.action_type().as_str(),
                    decision.need_cache,
                    decision.need_skip
                ),
            );
        }

        decision
    }

    fn rewrite_response(&self, _metadata: &mut Metadata) -> RewriteDecision {
        RewriteDecision {
            action: Some(self.direct_action.clone()),
            ..Default::default()
        }
    }

    fn serve_request(&self) -> bool {
        true
    }

    fn serve_response(&self) -> bool {
        false
    }

    fn header_rules(&self) -> Vec<Arc<dyn Rule>> {
        Vec::new()
    }

    fn body_rules(&self) -> Vec<Arc<dyn Rule>> {
        Vec::new()
    }

    fn redirect_rules(&self) -> Vec<Arc<dyn Rule>> {
        Vec::new()
    }
}
