//! `redirect.RedirectHeader`: rewrites the request URL in place when the
//! redirect stays on the same host.
//!
//! Redirecting to another host requires sending a new request with the
//! `SO_MARK` socket option (Go `sendRequest`) and writing its response to the
//! client; that path is deferred and currently returns an error.

use ua3f_core::common::{Action, ActionType, BoxError, Direction, Metadata};

use crate::regex::{compile, replace_all};

use super::RedirectError;

pub struct RedirectHeader {
    regex: fancy_regex::Regex,
    replace_value: String,
}

impl RedirectHeader {
    pub fn new(regex: &str, replace_value: impl Into<String>) -> Option<Self> {
        let regex = match compile(regex) {
            Ok(regex) => regex,
            Err(error) => {
                log::error!("Failed to compile regex for RedirectHeader error={error}");
                return None;
            }
        };
        Some(Self {
            regex,
            replace_value: replace_value.into(),
        })
    }
}

impl Action for RedirectHeader {
    fn action_type(&self) -> ActionType {
        ActionType::RedirectHeader
    }

    fn execute(&self, metadata: &mut Metadata) -> Result<bool, BoxError> {
        let request_url = metadata.url();

        if !self.regex.is_match(&request_url).unwrap_or(false) {
            return Ok(true);
        }

        let request_url = match replace_all(&self.regex, &request_url, &self.replace_value) {
            Ok(url) => url,
            Err(error) => {
                log::error!("r.regex.Replace error={error}");
                return Err(Box::new(error));
            }
        };
        let uri: http::Uri = request_url
            .parse()
            .map_err(|error: http::uri::InvalidUri| RedirectError::Url(error.to_string()))?;

        let request = metadata
            .request
            .as_ref()
            .ok_or(RedirectError::RequestNil)?;
        let authority = uri
            .authority()
            .map(|authority| authority.as_str())
            .unwrap_or_default()
            .to_string();

        if request.host == authority {
            metadata
                .request
                .as_mut()
                .ok_or(RedirectError::RequestNil)?
                .uri = uri;
            return Ok(true);
        }

        Err(RedirectError::CrossHost.into())
    }

    fn direction(&self) -> Direction {
        Direction::Request
    }

    fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "type": self.action_type().as_str(),
            "regex": self.regex.as_str(),
            "replace_value": self.replace_value,
        })
    }
}
