//! Port of `internal/server/server.go`: build the configured server mode.

use std::sync::Arc;

use ua3f_core::common::Server;
use ua3f_core::config::{Config, ServerMode};
use ua3f_core::statistics::Recorder;
use ua3f_mitm::mitm::MiddleMan;
use ua3f_rewrite::rewrite::new_rewriter;

use crate::desync::DesyncServer;
use crate::http::HttpServer;
use crate::netlink::NetlinkServer;
use crate::nfqueue::NfqueueServer;
use crate::redirect::RedirectServer;
use crate::socks5::Socks5Server;
use crate::tproxy::TproxyServer;

/// `server.NewServer`.
pub fn new_server(cfg: Arc<Config>) -> Result<Box<dyn Server>, String> {
    let recorder = Arc::new(Recorder::new());
    let rewriter = new_rewriter(&cfg, Some(recorder.clone()))
        .map_err(|error| format!("rewrite.New: {error}"))?;
    let middle_man = MiddleMan::new(&cfg)
        .map_err(|error| format!("mitm.NewMiddleMan: {error}"))?
        .map(Arc::new);
    if cfg.bpf_offload {
        // Go `sockmap.NewSockmap` returns an error when the BPF program cannot
        // be loaded and `server.NewServer` aborts; the Rust port has no loader
        // yet, so refuse to start instead of silently degrading.
        return Err(
            "BPF sockmap offload is not ported yet, please disable bpf-offload".to_string(),
        );
    }

    match cfg.server_mode {
        ServerMode::Http => Ok(Box::new(HttpServer::new(
            cfg, rewriter, recorder, middle_man,
        ))),
        ServerMode::Socks5 => Ok(Box::new(Socks5Server::new(
            cfg, rewriter, recorder, middle_man,
        ))),
        ServerMode::Tproxy => Ok(Box::new(TproxyServer::new(
            cfg, rewriter, recorder, middle_man,
        ))),
        ServerMode::Redirect => Ok(Box::new(RedirectServer::new(
            cfg, rewriter, recorder, middle_man,
        ))),
        ServerMode::Nfqueue => Ok(Box::new(NfqueueServer::new(cfg, rewriter, recorder))),
    }
}

/// `desync.New` / `netlink.New`: the auxiliary servers started next to the
/// main server and restarted on SIGHUP.
pub fn new_desync_server(cfg: Arc<Config>) -> DesyncServer {
    DesyncServer::new(cfg)
}

pub fn new_netlink_server(cfg: Arc<Config>) -> NetlinkServer {
    NetlinkServer::new(cfg)
}
