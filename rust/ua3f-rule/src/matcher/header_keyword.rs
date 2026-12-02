//! `match.HeaderKeyword`: a request header contains a keyword
//! (case-insensitive).

use std::sync::Arc;

use ua3f_core::common::metadata::header_value_to_string;
use ua3f_core::common::{Action, ActionTarget, Metadata, Rule, RuleType};
use ua3f_core::config;
use ua3f_core::statistics::Recorder;

pub struct HeaderKeyword {
    action: Arc<dyn Action>,
    header: String,
    /// The configured keyword, unchanged (`rule.MatchValue`). Go lowercases
    /// both sides at match time and keeps the original for JSON/logs.
    keyword: String,
}

impl HeaderKeyword {
    pub fn new(
        rule: &config::Rule,
        recorder: Option<Arc<Recorder>>,
        target: ActionTarget,
    ) -> Option<Arc<dyn Rule>> {
        let action = super::new_action(rule, recorder, target)?;
        Some(Arc::new(Self {
            action,
            header: rule.match_header.clone(),
            keyword: rule.match_value.clone(),
        }))
    }
}

/// `unicode.ToLower`: Go's simple one-rune-in/one-rune-out lowercase mapping.
///
/// Rust's `char::to_lowercase` performs *full* case conversion and can expand a
/// rune (e.g. `İ` U+0130 becomes `i` + U+0307). Go's `unicode.ToLower` maps
/// U+0130 to plain `i`, so take the first scalar of the full mapping. U+0130 is
/// the only expanding lowercase mapping, and for every code point known to
/// Go's Unicode tables the first scalar equals Go's simple mapping (Rust may
/// know newer code points than a given Go release).
fn go_lower_char(character: char) -> char {
    character.to_lowercase().next().unwrap_or(character)
}

/// `strings.ToLower`: per-rune simple lowercase.
fn go_to_lower(value: &str) -> String {
    value.chars().map(go_lower_char).collect()
}

impl Rule for HeaderKeyword {
    fn rule_type(&self) -> RuleType {
        RuleType::HeaderKeyword
    }

    fn matches(&self, metadata: &mut Metadata) -> bool {
        let Some(request) = metadata.request.as_ref() else {
            return false;
        };
        let header = request
            .headers
            .get(self.header.as_str())
            .map(header_value_to_string)
            .unwrap_or_default();
        go_to_lower(&header).contains(&go_to_lower(&self.keyword))
    }

    fn action(&self) -> Arc<dyn Action> {
        self.action.clone()
    }

    fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "type": self.rule_type().as_str(),
            "header": self.header,
            "keyword": self.keyword,
            "action": self.action.to_json(),
        })
    }
}
