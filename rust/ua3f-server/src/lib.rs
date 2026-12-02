//! UA3F server layer (port of `internal/server`).
//!
//! The base server handles one connection link: sniffing, HTTP message
//! parsing, rule rewriting and forwarding. Individual server modes (HTTP
//! proxy, SOCKS5, TPROXY, REDIRECT, NFQUEUE) build on top of it.

pub mod base;
pub mod desync;
pub mod http;
pub mod nfq;
pub mod netlink;
pub mod nfqueue;
pub mod redirect;
pub mod server;
pub mod socks5;
pub mod tproxy;
