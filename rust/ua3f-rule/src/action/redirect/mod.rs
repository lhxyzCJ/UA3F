//! Port of `internal/rule/action/redirect/`: URL redirect actions.
//!
//! The Go code writes the redirect response straight to the client
//! `net.Conn`; the Rust port writes through [`ConnLink::write_l`]. Redirects
//! to another host use the client in [`client`], whose dialer sets `SO_MARK`
//! like Go's `sendRequest`.

pub mod client;
pub mod redirect_302;
pub mod redirect_307;
pub mod redirect_header;

pub use redirect_302::Redirect302;
pub use redirect_307::Redirect307;
pub use redirect_header::RedirectHeader;

/// Errors the redirect actions return.
#[derive(Debug, thiserror::Error)]
pub enum RedirectError {
    #[error("request is nil")]
    RequestNil,

    #[error("redirect client connection is nil")]
    ClientConnNil,

    #[error("url.Parse: {0}")]
    Url(String),

    #[error("sendRequest: {0}")]
    Request(String),

    #[error("response body: {0}")]
    ResponseBody(String),

    #[error(transparent)]
    Io(#[from] std::io::Error),
}
