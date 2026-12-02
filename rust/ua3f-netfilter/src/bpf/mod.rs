//! eBPF offload units (port of `internal/bpf/`).
//!
//! Two independent programs are kept here:
//!
//! * [`tc`] loads the `tc/egress` classifiers that rewrite IPv4 headers and
//!   TCP options on the egress path without an NFQUEUE round trip.
//! * [`sockmap`] loads the sockhash fast path that redirects established
//!   non-HTTP connections between the two sockets in the kernel.
//!
//! The compiled objects are the same ones shipped with the Go tree, patched
//! only for aya: aya does not accept the `tc/egress` section name, so the Rust
//! copies under `obj/` were produced with
//! `llvm-objcopy --rename-section tc/egress=classifier`. The sockmap object is
//! unmodified.

pub mod iface;
pub mod sockmap;
pub mod tc;

pub use iface::{eligible_interfaces, Interface, InterfaceSkip, TcInterface};
pub use sockmap::{Sockmap, SockmapError};
pub use tc::{Tc, TcError};
