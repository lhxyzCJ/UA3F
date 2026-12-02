//! `header.Replace`: overwrites a header with a fixed value.

use std::sync::Arc;

use http::header::{HeaderName, HeaderValue};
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
        let value = HeaderValue::from_str(&self.value)?;

        let header = match self.direction {
            Direction::Request => metadata
                .request
                .as_ref()
                .ok_or(ActionError::RequestNil)?
                .headers
                .get(&name)
                .and_then(|value| value.to_str().ok())
                .unwrap_or_default()
                .to_string(),
            Direction::Response => metadata
                .response
                .as_ref()
                .ok_or(ActionError::ResponseNil)?
                .headers
                .get(&name)
                .and_then(|value| value.to_str().ok())
                .unwrap_or_default()
                .to_string(),
            Direction::Dual => String::new(),
        };

        if header.is_empty() {
            return Ok(self.contine);
        }

        match self.direction {
            Direction::Request => {
                metadata
                    .request
                    .as_mut()
                    .ok_or(ActionError::RequestNil)?
                    .headers
                    .insert(name, value);
            }
            Direction::Response => {
                metadata
                    .response
                    .as_mut()
                    .ok_or(ActionError::ResponseNil)?
                    .headers
                    .insert(name, value);
            }
            Direction::Dual => {}
        }

        if let Some(recorder) = &self.recorder {
            recorder.add_record(Record::Rewrite(RewriteRecord::new(
                metadata.dest_addr(),
                header.clone(),
                self.value.clone(),
            )));
        }
        log_info_with_addr(
            &metadata.src_addr(),
            &metadata.dest_addr(),
            &format!(
                "Rewrite {} from ({}) to ({})",
                self.header, header, self.value
            ),
        );

        Ok(self.contine)
    }

    fn direction(&self) -> Direction {
        self.direction
    }
}
