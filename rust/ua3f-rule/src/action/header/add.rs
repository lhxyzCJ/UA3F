//! `header.Add`: appends a header value.

use std::sync::Arc;

use http::header::{HeaderName, HeaderValue};
use ua3f_core::common::{Action, ActionType, BoxError, Direction, Metadata};
use ua3f_core::log::log_info_with_addr;
use ua3f_core::statistics::{Record, Recorder, RewriteRecord};

use super::super::ActionError;

pub struct Add {
    recorder: Option<Arc<Recorder>>,
    header: String,
    value: String,
    direction: Direction,
    contine: bool,
}

impl Add {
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

impl Action for Add {
    fn action_type(&self) -> ActionType {
        ActionType::Add
    }

    fn execute(&self, metadata: &mut Metadata) -> Result<bool, BoxError> {
        let name = HeaderName::from_bytes(self.header.as_bytes())?;
        // Go's `Header.Add` stores the configured string verbatim; `from_bytes`
        // accepts UTF-8/obs-text while still rejecting CR/LF.
        let value = HeaderValue::from_bytes(self.value.as_bytes())?;

        match self.direction {
            Direction::Request => {
                let request = metadata.request.as_mut().ok_or(ActionError::RequestNil)?;
                request.headers.append(name.clone(), value.clone());
            }
            Direction::Response => {
                let response = metadata.response.as_mut().ok_or(ActionError::ResponseNil)?;
                response.headers.append(name.clone(), value.clone());
            }
            Direction::Dual => {}
        }

        if let Some(recorder) = &self.recorder {
            recorder.add_record(Record::Rewrite(RewriteRecord::new(
                metadata.dest_addr(),
                "",
                self.value.clone(),
            )));
        }
        log_info_with_addr(
            &metadata.src_addr(),
            &metadata.dest_addr(),
            &format!("Add Header {} ({})", self.header, self.value),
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
