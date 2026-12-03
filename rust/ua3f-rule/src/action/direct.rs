//! `action.Direct`: keeps the request untouched.

use std::sync::Arc;

use ua3f_core::common::{Action, ActionType, BoxError, Direction, Metadata};
use ua3f_core::statistics::Recorder;

pub struct Direct {
    _recorder: Option<Arc<Recorder>>,
}

impl Direct {
    pub fn new(recorder: Option<Arc<Recorder>>) -> Self {
        Self {
            _recorder: recorder,
        }
    }
}

impl Action for Direct {
    fn action_type(&self) -> ActionType {
        ActionType::Direct
    }

    fn execute(&self, metadata: &mut Metadata) -> Result<bool, BoxError> {
        let _ = metadata.user_agent();
        Ok(false)
    }

    fn direction(&self) -> Direction {
        Direction::Dual
    }

    fn to_json(&self) -> serde_json::Value {
        serde_json::json!({ "type": self.action_type().as_str() })
    }
}
