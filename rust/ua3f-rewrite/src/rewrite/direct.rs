//! `rewrite.DirectRewriter`: logs the original User-Agent and leaves the
//! request untouched.

use std::sync::Arc;

use ua3f_core::common::{Action, Metadata, RewriteDecision, Rewriter, Rule};
use ua3f_core::log::{log_error_with_addr, log_info_with_addr};
use ua3f_rule::action::Direct;

pub struct DirectRewriter {
    action: Arc<dyn Action>,
}

impl DirectRewriter {
    pub fn new() -> Self {
        Self {
            action: Arc::new(Direct::new(None)),
        }
    }
}

impl Default for DirectRewriter {
    fn default() -> Self {
        Self::new()
    }
}

impl Rewriter for DirectRewriter {
    fn rewrite_request(&self, metadata: &mut Metadata) -> RewriteDecision {
        let ua = metadata.user_agent();
        log_info_with_addr(
            &metadata.src_addr(),
            &metadata.dest_addr(),
            &format!("Original User-Agent: ({ua})"),
        );

        let decision = RewriteDecision {
            action: Some(self.action.clone()),
            ..Default::default()
        };
        if let Err(error) = self.action.execute(metadata) {
            log_error_with_addr(
                &metadata.src_addr(),
                &metadata.dest_addr(),
                &format!("decision.Action.Execute: {error}"),
            );
        }
        decision
    }

    fn rewrite_response(&self, _metadata: &mut Metadata) -> RewriteDecision {
        RewriteDecision {
            action: Some(self.action.clone()),
            ..Default::default()
        }
    }

    fn serve_request(&self) -> bool {
        false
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
