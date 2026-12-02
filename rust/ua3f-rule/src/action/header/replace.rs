//! `header.Replace`: overwrites a header with a fixed value.

use std::sync::Arc;

use http::header::{HeaderName, HeaderValue};
use ua3f_core::common::metadata::header_value_to_string;
use ua3f_core::common::{Action, ActionType, BoxError, Direction, Metadata};
use ua3f_core::log::log_info_with_addr;
use ua3f_core::statistics::{Record, Recorder, RewriteRecord};

use super::super::ActionError;

pub struct Replace {
    recorder: Option<Arc<Recorder>>,
    header: String,
    value: String,
    direction: Direction,
    contine: bool,
}

impl Replace {
    pub fn new(
        recorder: Option<Arc<Recorder>>,
        header: impl Into<String>,
        value: impl Into<String>,
        contine: bool,
        direction: Direction,
    ) -> Self {
        Self {
            recorder,
            header: header.into(),
            value: value.into(),
            direction,
            contine,
        }
    }
}

impl Action for Replace {
    fn action_type(&self) -> ActionType {
        ActionType::Replace
    }

    fn execute(&self, metadata: &mut Metadata) -> Result<bool, BoxError> {
        let name = HeaderName::from_bytes(self.header.as_bytes())?;
        // Go's `Header.Set` stores the configured string verbatim; `from_bytes`
        // accepts UTF-8/obs-text while still rejecting CR/LF.
        let value = HeaderValue::from_bytes(self.value.as_bytes())?;

        // The Go code sets the header before it checks the original value, so a
        // missing header is still created here; only the record/log below are
        // skipped for it.
        let original = match self.direction {
            Direction::Request => {
                let request = metadata.request.as_mut().ok_or(ActionError::RequestNil)?;
                let original = request
                    .headers
                    .get(&name)
                    .map(header_value_to_string)
                    .unwrap_or_default();
                request.headers.insert(name, value);
                original
            }
            Direction::Response => {
                let response = metadata.response.as_mut().ok_or(ActionError::ResponseNil)?;
                let original = response
                    .headers
                    .get(&name)
                    .map(header_value_to_string)
                    .unwrap_or_default();
                response.headers.insert(name, value);
                original
            }
            Direction::Dual => String::new(),
        };

        if original.is_empty() {
            return Ok(self.contine);
        }

        if let Some(recorder) = &self.recorder {
            recorder.add_record(Record::Rewrite(RewriteRecord::new(
                metadata.dest_addr(),
                original.clone(),
                self.value.clone(),
            )));
        }
        log_info_with_addr(
            &metadata.src_addr(),
            &metadata.dest_addr(),
            &format!(
                "Rewrite {} from ({}) to ({})",
                self.header, original, self.value
            ),
        );

        Ok(self.contine)
    }

    fn direction(&self) -> Direction {
        self.direction
    }

    fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "type": self.action_type().as_str(),
            "header": self.header,
            "value": self.value,
            "continue": self.contine,
            "direction": self.direction.as_str(),
        })
    }
}
