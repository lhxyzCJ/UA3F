//! `header.ReplaceRegex`: rewrites a header value with a .NET-style regex
//! compiled case-insensitively (`regexp2.Compile("(?i)"+pattern)`).

use std::sync::Arc;

use http::header::{HeaderMap, HeaderName, HeaderValue};
use ua3f_core::common::metadata::header_value_to_string;
use ua3f_core::common::{Action, ActionType, BoxError, Direction, Metadata};
use ua3f_core::log::log_info_with_addr;
use ua3f_core::statistics::{Record, Recorder, RewriteRecord};

use crate::regex::{compile_case_insensitive, replace_all, CompiledRegex};

use super::super::ActionError;

pub struct ReplaceRegex {
    recorder: Option<Arc<Recorder>>,
    replace_regex: CompiledRegex,
    replace_header: String,
    replace_value: String,
    direction: Direction,
    contine: bool,
}

impl ReplaceRegex {
    pub fn new(
        recorder: Option<Arc<Recorder>>,
        replace_header: impl Into<String>,
        replace_regex: &str,
        replace_value: impl Into<String>,
        contine: bool,
        direction: Direction,
    ) -> Option<Self> {
        let replace_regex = match compile_case_insensitive(replace_regex) {
            Ok(regex) => regex,
            Err(error) => {
                ::log::error!("regexp2.Compile error={error}");
                return None;
            }
        };

        Some(Self {
            recorder,
            replace_regex,
            replace_header: replace_header.into(),
            replace_value: replace_value.into(),
            direction,
            contine,
        })
    }
}

/// Reads the first header value as Go sees it (`Header.Get`), keeping the raw
/// bytes for the no-match path.
fn read_header(headers: &HeaderMap, name: &HeaderName) -> (String, Option<HeaderValue>) {
    match headers.get(name) {
        Some(value) => (header_value_to_string(value), Some(value.clone())),
        None => (String::new(), None),
    }
}

impl Action for ReplaceRegex {
    fn action_type(&self) -> ActionType {
        ActionType::ReplaceRegex
    }

    fn execute(&self, metadata: &mut Metadata) -> Result<bool, BoxError> {
        let name = HeaderName::from_bytes(self.replace_header.as_bytes())?;

        let (header, raw_header) = match self.direction {
            Direction::Request => {
                let request = metadata.request.as_ref().ok_or(ActionError::RequestNil)?;
                read_header(&request.headers, &name)
            }
            Direction::Response => {
                let response = metadata.response.as_ref().ok_or(ActionError::ResponseNil)?;
                read_header(&response.headers, &name)
            }
            Direction::Dual => (String::new(), None),
        };

        if header.is_empty() {
            return Ok(self.contine);
        }

        // regexp2's `Replace` returns the input string unchanged when there is
        // no match, and Go's Header.Set then stores those exact bytes again.
        // Reusing the raw value avoids writing the U+FFFD view back for
        // invalid UTF-8 header bytes.
        let (replace_value, new_value) = match self.replace_regex.is_match(&header) {
            Ok(false) => (
                header.clone(),
                raw_header.unwrap_or_else(|| HeaderValue::from_static("")),
            ),
            Ok(true) => {
                // Go falls back to the literal replacement when expansion fails.
                let replace_value =
                    match replace_all(&self.replace_regex, &header, &self.replace_value) {
                        Ok(value) => value,
                        Err(error) => {
                            log::error!("r.replaceRegex.Replace error={error}");
                            self.replace_value.clone()
                        }
                    };
                let value = HeaderValue::from_bytes(replace_value.as_bytes())?;
                (replace_value, value)
            }
            Err(error) => {
                log::error!("r.replaceRegex.MatchString error={error}");
                let value = HeaderValue::from_bytes(self.replace_value.as_bytes())?;
                (self.replace_value.clone(), value)
            }
        };

        match self.direction {
            Direction::Request => {
                let request = metadata.request.as_mut().ok_or(ActionError::RequestNil)?;
                request.headers.insert(name, new_value);
            }
            Direction::Response => {
                let response = metadata.response.as_mut().ok_or(ActionError::ResponseNil)?;
                response.headers.insert(name, new_value);
            }
            Direction::Dual => {}
        }

        if let Some(recorder) = &self.recorder {
            recorder.add_record(Record::Rewrite(RewriteRecord::new(
                metadata.dest_addr(),
                header.clone(),
                replace_value.clone(),
            )));
        }

        log_info_with_addr(
            &metadata.src_addr(),
            &metadata.dest_addr(),
            &format!(
                "Rewrite {} from ({}) to ({})",
                self.replace_header, header, replace_value
            ),
        );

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
            "header": self.replace_header,
            "regex": self.replace_regex.as_str(),
            "value": self.replace_value,
            "continue": self.contine,
            "direction": self.direction.as_str(),
        })
    }
}
