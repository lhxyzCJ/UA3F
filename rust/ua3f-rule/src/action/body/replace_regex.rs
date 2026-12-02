//! `body.ReplaceRegex`: rewrites a request/response body with a .NET-style
//! regex (`regexp2.Compile(pattern)`, case-sensitive).

use std::sync::Arc;

use ua3f_core::common::{Action, ActionType, BoxError, Direction, Metadata};
use ua3f_core::statistics::Recorder;

use crate::regex::{compile, replace_all};

use super::super::ActionError;

pub struct ReplaceRegex {
    // Kept for parity with the Go struct; the body action never reads it.
    _recorder: Option<Arc<Recorder>>,
    replace_regex: fancy_regex::Regex,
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
        let replace_regex = match compile(replace_regex) {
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

        let body_str = match body {
            Some(body) => String::from_utf8_lossy(&body).into_owned(),
            None => String::new(),
        };

        // Go falls back to the original body when the replacement fails.
        let replace_value = match replace_all(&self.replace_regex, &body_str, &self.replace_value) {
            Ok(value) => value,
            Err(error) => {
                log::error!("r.replaceRegex.Replace error={error}");
                body_str.clone()
            }
        };

        match self.direction {
            Direction::Request => {
                metadata.update_request_body(replace_value.into_bytes(), true);
            }
            Direction::Response => {
                metadata.update_response_body(replace_value.into_bytes(), true);
            }
            Direction::Dual => {}
        }

        Ok(self.contine)
    }

    fn direction(&self) -> Direction {
        self.direction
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
