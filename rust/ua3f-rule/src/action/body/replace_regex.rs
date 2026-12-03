//! `body.ReplaceRegex`: rewrites a request/response body with a .NET-style
//! regex (`regexp2.Compile(pattern)`, case-sensitive).

use std::sync::Arc;

use ua3f_core::common::metadata::go_string_from_bytes;
use ua3f_core::common::{Action, ActionType, BoxError, Direction, Metadata};
use ua3f_core::statistics::Recorder;

use crate::regex::{compile_source, replace_all, CompiledRegex};

use super::super::ActionError;

pub struct ReplaceRegex {
    // Kept for parity with the Go struct; the body action never reads it.
    _recorder: Option<Arc<Recorder>>,
    replace_regex: CompiledRegex,
    replace_value: String,
    direction: Direction,
    contine: bool,
}

impl ReplaceRegex {
    pub fn new(
        recorder: Option<Arc<Recorder>>,
        replace_regex: &str,
        replace_value: impl Into<String>,
        contine: bool,
        direction: Direction,
    ) -> Option<Self> {
        let replace_regex = match compile_source(replace_regex) {
            Ok(regex) => regex,
            Err(error) => {
                ::log::error!("regexp2.Compile error={error}");
                return None;
            }
        };

        Some(Self {
            _recorder: recorder,
            replace_regex,
            replace_value: replace_value.into(),
            direction,
            contine,
        })
    }
}

impl Action for ReplaceRegex {
    fn action_type(&self) -> ActionType {
        ActionType::ReplaceRegex
    }

    fn execute(&self, metadata: &mut Metadata) -> Result<bool, BoxError> {
        let body = match self.direction {
            Direction::Request => {
                if metadata.request.is_none() {
                    return Err(ActionError::RequestNil.into());
                }
                metadata.request_body(true)
            }
            Direction::Response => {
                if metadata.response.is_none() {
                    return Err(ActionError::ResponseNil.into());
                }
                metadata.response_body(true)
            }
            Direction::Dual => None,
        };

        // Go keeps the body bytes and only converts them to a string view for
        // the regex. regexp2 decodes the input to `[]rune`, mapping each
        // invalid byte to `U+FFFD`; when there is no match it returns the
        // original string, so the original bytes must be written back
        // unchanged instead of the lossy view.
        let original = body.unwrap_or_default();
        let body_str = go_string_from_bytes(&original);

        // A match error is treated like a regexp2 `Replace` error: fall through
        // to the replacement attempt, whose error path restores the original.
        let matched = self.replace_regex.is_match(&body_str).unwrap_or(true);

        let replace_value = if matched {
            match replace_all(&self.replace_regex, &body_str, &self.replace_value) {
                Ok(value) => value.into_bytes(),
                Err(error) => {
                    log::error!("r.replaceRegex.Replace error={error}");
                    original.clone()
                }
            }
        } else {
            original.clone()
        };

        match self.direction {
            Direction::Request => {
                metadata.update_request_body(replace_value, true);
            }
            Direction::Response => {
                metadata.update_response_body(replace_value, true);
            }
            Direction::Dual => {}
        }

        Ok(self.contine)
    }

    fn direction(&self) -> Direction {
        self.direction
    }

    fn continue_on_error(&self) -> bool {
        self.contine
    }

    fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "type": self.action_type().as_str(),
            "regex": self.replace_regex.as_str(),
            "value": self.replace_value,
            "continue": self.contine,
            "direction": self.direction.as_str(),
        })
    }
}
