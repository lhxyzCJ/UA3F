//! UA3F core logic, ported from the Go implementation in `internal/`.
//!
//! The port proceeds wave by wave (see `rust/MAP.md`); this crate currently
//! contains the wave 0 units: `config` and `sniff`.

pub mod common;
pub mod config;
pub mod daemon;
pub mod log;
pub mod sniff;
pub mod statistics;
