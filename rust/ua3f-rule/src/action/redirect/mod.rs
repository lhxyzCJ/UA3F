//! Port of `internal/rule/action/redirect/`: URL redirect actions.
//!
//! The Go code writes the redirect response straight to the client
//! `net.Conn`; the Rust port writes through [`ConnLink::write_l`]. Redirecting
//! to another host needs an HTTP client with the `SO_MARK` socket option and is
//! deferred (it is documented in `MAP.md`).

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

    #[error("redirect to another host is not ported yet")]
    CrossHost,

    #[error(transparent)]
    Io(#[from] std::io::Error),
}
