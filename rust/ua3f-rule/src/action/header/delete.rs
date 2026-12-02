//! `header.Delete`: removes a header.

use std::sync::Arc;

use http::header::HeaderName;
use ua3f_core::common::{Action, ActionType, BoxError, Direction, Metadata};
use ua3f_core::log::log_info_with_addr;
use ua3f_core::statistics::{Record, Recorder, RewriteRecord};

use super::super::ActionError;

pub struct Delete {
    recorder: Option<Arc<Recorder>>,
    header: String,
    direction: Direction,
    contine: bool,
}

impl Delete {
    pub fn new(
        recorder: Option<Arc<Recorder>>,
        header: impl Into<String>,
        contine: bool,
        direction: Direction,
    ) -> Self {
        Self {
            recorder,
            header: header.into(),
            direction,
            contine,
        }
    }
}

impl Action for Delete {
    fn action_type(&self) -> ActionType {
        ActionType::Delete
    }

    fn execute(&self, metadata: &mut Metadata) -> Result<bool, BoxError> {
        let name = HeaderName::from_bytes(self.header.as_bytes())?;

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

        // Go removes the header before the empty-value check (`Del` runs
        // unconditionally), so an empty-valued header is still deleted.
        match self.direction {
            Direction::Request => {
                metadata
                    .request
                    .as_mut()
                    .ok_or(ActionError::RequestNil)?
                    .headers
                    .remove(&name);
            }
            Direction::Response => {
                metadata
                    .response
                    .as_mut()
                    .ok_or(ActionError::ResponseNil)?
                    .headers
                    .remove(&name);
            }
            Direction::Dual => {}
        }

        if header.is_empty() {
            return Ok(self.contine);
        }

        if let Some(recorder) = &self.recorder {
            recorder.add_record(Record::Rewrite(RewriteRecord::new(
                metadata.dest_addr(),
                header.clone(),
                "",
            )));
        }
        log_info_with_addr(
            &metadata.src_addr(),
            &metadata.dest_addr(),
            &format!("Delete Header {} ({})", self.header, header),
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
            "continue": self.contine,
            "direction": self.direction.as_str(),
        })
    }
}
