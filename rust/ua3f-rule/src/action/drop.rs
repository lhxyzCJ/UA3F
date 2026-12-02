//! `action.Drop`: logs the request and lets the server drop it.

use std::sync::Arc;

use ua3f_core::common::{Action, ActionType, BoxError, Direction, Metadata};
use ua3f_core::log::log_info_with_addr;
use ua3f_core::statistics::Recorder;

pub struct Drop {
    _recorder: Option<Arc<Recorder>>,
    direction: Direction,
}

impl Drop {
    pub fn new(recorder: Option<Arc<Recorder>>, direction: Direction) -> Self {
        Self {
            _recorder: recorder,
            direction,
        }
    }
}

impl Action for Drop {
    fn action_type(&self) -> ActionType {
        ActionType::Drop
    }

    fn execute(&self, metadata: &mut Metadata) -> Result<bool, BoxError> {
        log_info_with_addr(&metadata.src_addr(), &metadata.dest_addr(), "Drop Request");
        Ok(false)
    }

    fn direction(&self) -> Direction {
        self.direction
    }

    fn to_json(&self) -> serde_json::Value {
        serde_json::json!({ "type": self.action_type().as_str(), "direction": self.direction.as_str() })
    }
}
