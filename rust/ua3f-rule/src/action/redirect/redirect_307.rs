//! `redirect.Redirect307`: answers the request with a 307 to the rewritten URL.

use ua3f_core::common::{Action, ActionType, BoxError, Direction, Metadata};

use crate::regex::{compile_source, replace_all, CompiledRegex};

use super::RedirectError;

pub struct Redirect307 {
    regex: CompiledRegex,
    replace_value: String,
}

impl Redirect307 {
    pub fn new(regex: &str, replace_value: impl Into<String>) -> Option<Self> {
        let regex = match compile_source(regex) {
            Ok(regex) => regex,
            Err(error) => {
                log::error!("Failed to compile regex for Redirect307 error={error}");
                return None;
            }
        };
        Some(Self {
            regex,
            replace_value: replace_value.into(),
        })
    }
}

impl Action for Redirect307 {
    fn action_type(&self) -> ActionType {
        ActionType::Redirect307
    }

    fn execute(&self, metadata: &mut Metadata) -> Result<bool, BoxError> {
        let url = metadata.url();

        if !self.regex.is_match(&url).unwrap_or(false) {
            return Ok(true);
        }

        let url = match replace_all(&self.regex, &url, &self.replace_value) {
            Ok(url) => url,
            Err(error) => {
                log::error!("r.regex.Replace error={error}");
                return Err(Box::new(error));
            }
        };
        let response = format!(
            "HTTP/1.1 307 Temporary Redirect\r\nLocation: {url}\r\nContent-Length: 0\r\n\r\n"
        );

        let conn_link = metadata
            .conn_link
            .as_ref()
            .ok_or(RedirectError::ClientConnNil)?;
        // The redirect decision is terminal even when the response cannot be
        // written (closed client or a writer queue that stayed full past the
        // timeout): forwarding the request to the origin afterwards would
        // bypass the configured redirect and could append the origin response
        // to a partial redirect.
        match conn_link.write_l(response.as_bytes()) {
            Ok(()) => Ok(false),
            Err(error) => {
                log::error!("redirect response write error={error}");
                Ok(false)
            }
        }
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
