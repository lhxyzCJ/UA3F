//! Port of `internal/rewrite/`: `rewrite.New` and the four rewriters.

pub mod direct;
pub mod global;
pub mod packet;
pub mod rule;

use std::sync::Arc;

use ua3f_core::common::Rewriter;
use ua3f_core::config::{Config, RewriteMode, ServerMode};
use ua3f_core::statistics::Recorder;

pub use direct::DirectRewriter;
pub use global::GlobalRewriter;
pub use packet::PacketRewriter;
pub use rule::RuleRewriter;

/// Errors building a rewriter.
#[derive(Debug, thiserror::Error)]
pub enum RewriteError {
    #[error("regexp2.Compile: {0}")]
    Regex(#[from] ua3f_rule::regex::RegexError),

    #[error("failed to create rewrite action")]
    Action,

    #[error("rule.NewEngine: {0}")]
    RuleEngine(#[from] ua3f_rule::engine::EngineError),
}

/// `rewrite.New`: the rewriter for a configuration.
pub fn new_rewriter(
    cfg: &Config,
    recorder: Option<Arc<Recorder>>,
) -> Result<Arc<dyn Rewriter>, RewriteError> {
    if cfg.server_mode == ServerMode::Nfqueue {
        return Ok(Arc::new(PacketRewriter::new(cfg, recorder)?));
    }

    match cfg.rewrite_mode {
        RewriteMode::Direct => Ok(Arc::new(DirectRewriter::new())),
        RewriteMode::Global => Ok(Arc::new(GlobalRewriter::new(cfg, recorder)?)),
        RewriteMode::Rule => Ok(Arc::new(RuleRewriter::new(cfg, recorder)?)),
    }
}
