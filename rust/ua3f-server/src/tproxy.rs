//! Port of `internal/server/tproxy`: TPROXY transparent proxy mode.
//!
//! The kernel hands the original destination to a listener opened with
//! `IP_TRANSPARENT`; the destination is read from the accepted socket's local
//! address, then a marked socket dials the real server.

use std::io;
use std::net::IpAddr;
use std::os::fd::AsRawFd;
use std::sync::Arc;

use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

use ua3f_core::common::{ConnStream, Rewriter, Server, ServerError, TcpConn};
use ua3f_core::config::Config;
use ua3f_core::sniff::Protocol;
use ua3f_core::statistics::Recorder;
use ua3f_mitm::mitm::MiddleMan;
use ua3f_netfilter::bpf::Sockmap;
use ua3f_netfilter::{
    interface_addrs, sidecar, Backend, Firewall, FirewallHooks, NetfilterError, Nft, Runner,
    SystemRunner, IPT_RULE_IGNORE_IP, IPT_RULE_IGNORE_LAN, IPT_RULE_IGNORE_PORTS,
    IPT_RULE_IGNORE_REPLY, LANSET, SC, SKIP_IPSET,
};
use ua3f_rewrite::rewrite::new_rewriter;

use crate::base::{self, BaseServer, SO_INJECT_MARK, SO_MARK};

const TABLE: &str = "mangle";
const CHAIN_PRE: &str = "UA3F";
const CHAIN_OUT: &str = "UA3F_OUTPUT";
const CHAIN_SIDECAR: &str = "UA3F_SIDECAR";
const JUMP_POINT_PRE: &str = "PREROUTING";
const JUMP_POINT_OUT: &str = "OUTPUT";
const TPROXY_FW_MARK: u16 = 0x1c9;
const TPROXY_ROUTE_TABLE: u16 = 0x1c9;
const TPROXY_SIDECAR_MARK: &str = "7894";

const FAKE_IPS: &[&str] = &["198.18.0.0/16", "28.0.0.1/8", "198.18.0.1/15"];

/// Linux `SOMAXCONN` (`syscall.SOMAXCONN`, 128 on Linux amd64). Go's
/// `maxListenerBacklog` uses it for a missing, unparseable or non-positive
/// `somaxconn` value. A parsed value in `1..0xFFFFFF` is used (Go's `dtoi`
/// reports `>= 0xFFFFFF` as invalid); values above 65535 are clamped by
/// `maxAckBacklog` on kernels >= 4.1 (effectively `u32::MAX`, so the Rust `i32`
/// listen API caps at `i32::MAX`). The kernel clamps again at `listen(2)` time.
/// Keep in sync with `ua3f_api::api::listen_backlog`.
const FALLBACK_LISTEN_BACKLOG: i32 = 128;
/// Go `net/parse.go`'s `dtoi` cap: values at or above this fail to parse.
const GO_DTOI_BIG: i64 = 0x00FF_FFFF;

/// Effective listener backlog used by Go's `net.Listen`: the kernel
/// `somaxconn` value (`maxListenerBacklog`).
pub(crate) fn listen_backlog() -> i32 {
    listen_backlog_from("/proc/sys/net/core/somaxconn")
}

fn listen_backlog_from(path: &str) -> i32 {
    let Ok(contents) = std::fs::read_to_string(path) else {
        return FALLBACK_LISTEN_BACKLOG;
    };
    let Some(token) = contents.split_whitespace().next() else {
        return FALLBACK_LISTEN_BACKLOG;
    };
    let digits: String = token
        .chars()
        .take_while(|character| character.is_ascii_digit())
        .collect();
    let Ok(backlog) = digits.parse::<i64>() else {
        return FALLBACK_LISTEN_BACKLOG;
    };
    if backlog == 0 || backlog >= GO_DTOI_BIG {
        return FALLBACK_LISTEN_BACKLOG;
    }
    backlog.min(i64::from(i32::MAX)) as i32
}

/// `tproxy.Server`.
pub struct TproxyServer {
    base: BaseServer,
    firewall: Arc<Firewall>,
    listener: Option<std::net::TcpListener>,
    include_lan_routes: bool,
    so_mark: i32,
    tproxy_fw_mark: u16,
    tproxy_route_table: u16,
    ignore_marks: Vec<String>,
    done: Option<oneshot::Sender<()>>,
    accept_task: Option<JoinHandle<()>>,
    watch_task: Option<JoinHandle<()>>,
    skip_ip_rx: Option<mpsc::Receiver<IpAddr>>,
    loop_addrs: std::collections::HashSet<String>,
}

impl TproxyServer {
    pub fn new(
        cfg: Arc<Config>,
        rewriter: Arc<dyn Rewriter>,
        recorder: Arc<Recorder>,
        middle_man: Option<Arc<MiddleMan>>,
    ) -> Self {
        Self::with_runner(cfg, rewriter, recorder, middle_man, Arc::new(SystemRunner))
    }

    pub fn with_runner(
        cfg: Arc<Config>,
        rewriter: Arc<dyn Rewriter>,
        recorder: Arc<Recorder>,
        middle_man: Option<Arc<MiddleMan>>,
        runner: Arc<dyn Runner>,
    ) -> Self {
        Self::with_runner_and_backend(cfg, rewriter, recorder, middle_man, runner, None)
    }

    pub fn with_runner_and_backend(
        cfg: Arc<Config>,
        rewriter: Arc<dyn Rewriter>,
        recorder: Arc<Recorder>,
        middle_man: Option<Arc<MiddleMan>>,
        runner: Arc<dyn Runner>,
        backend: Option<Backend>,
    ) -> Self {
        let (skip_ip_tx, skip_ip_rx) = mpsc::channel(512);
        let mut base = BaseServer::new(cfg.clone(), rewriter, recorder, middle_man);
        base.skip_ip_tx = Some(skip_ip_tx);
        let include_lan_routes = cfg.include_lan_routes;
        let firewall = match backend {
            Some(backend) => Firewall::with_backend(runner, backend),
            None => Firewall::new(runner),
        };
        Self {
            base,
            firewall: Arc::new(firewall),
            listener: None,
            include_lan_routes,
            so_mark: SO_MARK,
            tproxy_fw_mark: TPROXY_FW_MARK,
            tproxy_route_table: TPROXY_ROUTE_TABLE,
            ignore_marks: vec!["0x162".to_string(), "0x1ed4".to_string()],
            done: None,
            accept_task: None,
            watch_task: None,
            skip_ip_rx: Some(skip_ip_rx),
            loop_addrs: std::collections::HashSet::new(),
        }
    }

    /// Installs the shared BPF sockmap (Go passes `sm` to `tproxy.New`).
    pub fn with_sockmap(mut self, sockmap: Option<Arc<Sockmap>>) -> Self {
        self.base.sockmap = sockmap;
        self
    }

    pub fn firewall(&self) -> &Arc<Firewall> {
        &self.firewall
    }

    pub fn base_config(&self) -> Arc<Config> {
        self.base.cfg.clone()
    }

    /// Open the transparent listener (SO_REUSEADDR + IP_TRANSPARENT).
    fn bind(&mut self) -> io::Result<()> {
        let socket = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        )?;
        socket.set_reuse_address(true)?;
        let fd = socket.as_raw_fd();
        let one: libc::c_int = 1;
        let rc = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_IP,
                libc::IP_TRANSPARENT,
                &one as *const libc::c_int as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        let addr: std::net::SocketAddr = format!("0.0.0.0:{}", self.base.cfg.port)
            .parse()
            .map_err(|error| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid address: {error}"),
                )
            })?;
        socket.bind(&addr.into())?;
        socket.listen(listen_backlog())?;
        socket.set_nonblocking(true)?;
        let listener: std::net::TcpListener = socket.into();
        self.listener = Some(listener);
        Ok(())
    }

    fn build_loop_addrs(&mut self) {
        let port = self.base.cfg.port;
        self.loop_addrs.clear();
        if let Ok(addrs) = interface_addrs() {
            for (ip, _) in addrs {
                if let IpAddr::V4(ip) = ip {
                    self.loop_addrs.insert(format!("{ip}:{port}"));
                } else if let IpAddr::V6(ip) = ip {
                    self.loop_addrs.insert(format!("[{ip}]:{port}"));
                }
            }
        }
    }

    fn start_watch(&mut self) {
        let Some(mut skip_ip_rx) = self.skip_ip_rx.take() else {
            return;
        };
        let firewall = self.firewall.clone();
        self.watch_task = Some(tokio::spawn(async move {
            let _ = firewall.add_skip_domains();
            let mut ticker = tokio::time::interval(std::time::Duration::from_secs(600));
            loop {
                tokio::select! {
                    _ = ticker.tick() => {
                        let _ = firewall.add_skip_domains();
                    }
                    ip = skip_ip_rx.recv() => {
                        match ip {
                            Some(ip) => {
                                if let Err(error) = firewall.add_skip_ip(ip) {
                                    log::warn!("NftAddSkipIP/IptAddSkipIP error={error}");
                                }
                            }
                            None => break,
                        }
                    }
                }
            }
        }));
    }

    fn start_accept(&mut self) -> io::Result<()> {
        let Some(listener) = self.listener.take() else {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "listener is nil",
            ));
        };
        let (done_tx, done_rx) = oneshot::channel();
        self.done = Some(done_tx);
        let base = self.base.clone();
        let loop_addrs = self.loop_addrs.clone();
        let so_mark = self.so_mark;
        self.accept_task = Some(tokio::spawn(async move {
            let listener = match TcpListener::from_std(listener) {
                Ok(listener) => listener,
                Err(error) => {
                    log::error!("TcpListener::from_std error={error}");
                    return;
                }
            };
            tokio::pin!(done_rx);
            loop {
                tokio::select! {
                    _ = &mut done_rx => break,
                    accepted = listener.accept() => {
                        let (stream, remote) = match accepted {
                            Ok(accepted) => accepted,
                            Err(error) => {
                                if error.raw_os_error() == Some(libc::EMFILE) {
                                    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                                }
                                log::error!("s.listener.Accept error={error}");
                                continue;
                            }
                        };
                        log::debug!("Accepted connection remote={remote}");
                        let base = base.clone();
                        let loop_addrs = loop_addrs.clone();
                        tokio::spawn(async move {
                            handle_client(base, stream, loop_addrs, so_mark).await;
                        });
                    }
                }
            }
        }));
        Ok(())
    }

    fn start_with_listener(&mut self) -> Result<(), ServerError> {
        self.build_loop_addrs();
        self.start_accept()?;
        self.start_watch();
        Ok(())
    }

    fn start_inner(&mut self) -> Result<(), ServerError> {
        self.firewall
            .setup(&self.base.cfg, self)
            .map_err(|error| ServerError::Message(error.to_string()))?;
        if self.listener.is_none() {
            self.bind()?;
        }
        self.base.recorder.start();
        self.start_with_listener()
    }
}

async fn handle_client(
    base: BaseServer,
    stream: tokio::net::TcpStream,
    loop_addrs: std::collections::HashSet<String>,
    so_mark: i32,
) {
    let addr = match stream.local_addr() {
        Ok(addr) => addr.to_string(),
        Err(error) => {
            log::error!("client.LocalAddr error={error}");
            return;
        }
    };
    if loop_addrs.contains(&addr) {
        log::warn!("loop detected, dropping connection to self addr={addr}");
        return;
    }
    let target = match base::connect_async(addr.clone(), so_mark).await {
        Ok(target) => target,
        Err(error) => {
            log::warn!("base.Connect addr={addr} error={error}");
            return;
        }
    };
    let l_addr = stream
        .peer_addr()
        .map(|addr| addr.to_string())
        .unwrap_or_default();
    let client: Box<dyn ConnStream> = match TcpConn::new(stream) {
        Ok(conn) => Box::new(conn),
        Err(error) => {
            log::error!("TcpConn::new client error={error}");
            return;
        }
    };
    let server: Box<dyn ConnStream> = match TcpConn::new(target) {
        Ok(conn) => Box::new(conn),
        Err(error) => {
            log::error!("TcpConn::new target error={error}");
            return;
        }
    };
    base.serve_conn_link(client, server, l_addr, addr, Protocol::Tcp)
        .await;
}

impl FirewallHooks for TproxyServer {
    fn nft_setup(&self, fw: &Firewall, _cfg: &Config) -> Result<(), NetfilterError> {
        fw.add_tproxy_route(self.tproxy_fw_mark, self.tproxy_route_table)?;
        let nft = Nft::new(fw.runner(), fw.table().clone());
        let table = fw.table();
        let mut lines: Vec<String> = Vec::new();
        lines.push(format!("add table {} {}", table.family, table.name));
        nft.add_lan_ip(&mut lines);
        nft.add_lan_ip6(&mut lines);
        nft.add_skip_ip(&mut lines);
        nft.add_skip_ip6(&mut lines);
        let is_shellcrash = sidecar() == SC;
        if is_shellcrash {
            lines.push(format!(
                "add chain {} {} {CHAIN_SIDECAR} {{ type filter hook prerouting priority mangle - 20; }}",
                table.family, table.name
            ));
            for (family, target) in [("ip", "127.0.0.1"), ("ip6", "[::1]")] {
                lines.push(format!(
                    "add rule {} {} {CHAIN_SIDECAR} meta l4proto tcp mark {} mark set {TPROXY_SIDECAR_MARK} tproxy {family} to {target}:{} counter accept",
                    table.family, table.name, self.tproxy_fw_mark, self.base.cfg.port
                ));
            }
        }
        lines.push(format!(
            "add chain {} {} PREROUTING {{ type filter hook prerouting priority filter + 20; }}",
            table.family, table.name
        ));
        let mut pre: Vec<String> = vec![
            ua3f_netfilter::nft_rule_ignore_not_tcp(),
            ua3f_netfilter::nft_rule_ignore_reply(),
            ua3f_netfilter::nft_rule_ignore_fake_ip(),
        ];
        if !self.include_lan_routes {
            pre.push(ua3f_netfilter::nft_rule_ignore_lan());
            pre.push(ua3f_netfilter::nft_rule_ignore_lan6());
        }
        pre.push(ua3f_netfilter::nft_rule_ignore_ip());
        pre.push(ua3f_netfilter::nft_rule_ignore_ip6());
        pre.push(ua3f_netfilter::nft_rule_ignore_ports());
        pre.push(format!("mark {} counter return", self.so_mark));
        for mark in &self.ignore_marks {
            pre.push(format!("mark {{{mark}}} counter return"));
        }
        for (family, target) in [("ip", "127.0.0.1"), ("ip6", "[::1]")] {
            pre.push(format!(
                "meta l4proto tcp mark {} tproxy {family} to {target}:{} counter accept",
                self.tproxy_fw_mark, self.base.cfg.port
            ));
        }
        for (family, target) in [("ip", "127.0.0.1"), ("ip6", "[::1]")] {
            pre.push(format!(
                "meta l4proto tcp mark set {} tproxy {family} to {target}:{} counter accept",
                self.tproxy_fw_mark, self.base.cfg.port
            ));
        }
        for rule in pre {
            lines.push(format!(
                "add rule {} {} PREROUTING {}",
                table.family, table.name, rule
            ));
        }
        lines.push(format!(
            "add chain {} {} OUTPUT {{ type route hook output priority filter + 20; }}",
            table.family, table.name
        ));
        let mut out: Vec<String> = vec![
            ua3f_netfilter::nft_rule_ignore_not_tcp(),
            ua3f_netfilter::nft_rule_ignore_reply(),
            ua3f_netfilter::nft_rule_ignore_fake_ip(),
        ];
        if !self.include_lan_routes {
            out.push(ua3f_netfilter::nft_rule_ignore_lan());
            out.push(ua3f_netfilter::nft_rule_ignore_lan6());
        }
        out.push(ua3f_netfilter::nft_rule_ignore_ip());
        out.push(ua3f_netfilter::nft_rule_ignore_ip6());
        out.push(ua3f_netfilter::nft_rule_ignore_ports());
        out.push(format!("mark {} counter return", self.so_mark));
        out.push(format!("mark {SO_INJECT_MARK} counter return"));
        out.push(format!(
            "meta skgid {{{}}} counter return",
            ua3f_netfilter::skip_gids()
        ));
        let gid = unsafe { libc::getgid() };
        out.push(format!(
            "meta l4proto tcp meta skgid {gid} mark set {} counter accept",
            self.tproxy_fw_mark
        ));
        out.push(format!(
            "meta l4proto tcp mark set {} counter accept",
            self.tproxy_fw_mark
        ));
        for rule in out {
            lines.push(format!(
                "add rule {} {} OUTPUT {}",
                table.family, table.name, rule
            ));
        }
        nft.run_script(&lines)
    }

    fn nft_cleanup(&self, fw: &Firewall) -> Result<(), NetfilterError> {
        fw.delete_tproxy_route(self.tproxy_fw_mark, self.tproxy_route_table);
        let nft = Nft::new(fw.runner(), fw.table().clone());
        nft.delete_table()
    }

    fn ipt_setup(&self, fw: &Firewall, _cfg: &Config) -> Result<(), NetfilterError> {
        fw.add_tproxy_route(self.tproxy_fw_mark, self.tproxy_route_table)?;
        let ipt = ua3f_netfilter::Iptables::new(fw.runner());
        if !ipt.ipset_check() {
            return Err(NetfilterError::Command {
                program: "ipset".to_string(),
                args: vec!["--version".to_string()],
                stderr: "ipset is not available".to_string(),
            });
        }
        ipt.ipset_create(LANSET, "hash:net", "inet", None, false)?;
        for cidr in ua3f_netfilter::lan_cidrs() {
            ipt.ipset_add(LANSET, cidr, false)?;
        }
        ipt.ipset_create(SKIP_IPSET, "hash:ip", "inet", Some(3600), false)?;
        let _ = fw.add_skip_domains();
        if sidecar() == SC {
            ipt.new_chain(TABLE, CHAIN_SIDECAR)?;
            ipt.insert(
                TABLE,
                JUMP_POINT_PRE,
                1,
                &["-p", "tcp", "-j", CHAIN_SIDECAR],
            )?;
            let mark = self.tproxy_fw_mark.to_string();
            let port = self.base.cfg.port.to_string();
            ipt.append(
                TABLE,
                CHAIN_SIDECAR,
                &[
                    "-p",
                    "tcp",
                    "-m",
                    "mark",
                    "--mark",
                    &mark,
                    "-j",
                    "TPROXY",
                    "--on-ip",
                    "127.0.0.1",
                    "--on-port",
                    &port,
                    "--tproxy-mark",
                    TPROXY_SIDECAR_MARK,
                ],
            )?;
        }
        ipt.new_chain(TABLE, CHAIN_PRE)?;
        ipt.new_chain(TABLE, CHAIN_OUT)?;
        ipt.append(TABLE, JUMP_POINT_PRE, &["-p", "tcp", "-j", CHAIN_PRE])?;
        ipt.append(TABLE, JUMP_POINT_OUT, &["-p", "tcp", "-j", CHAIN_OUT])?;
        // PREROUTING chain
        ipt.append(TABLE, CHAIN_PRE, IPT_RULE_IGNORE_REPLY)?;
        if !self.include_lan_routes {
            ipt.append(TABLE, CHAIN_PRE, IPT_RULE_IGNORE_LAN)?;
        }
        ipt.append(TABLE, CHAIN_PRE, IPT_RULE_IGNORE_IP)?;
        ipt.append(TABLE, CHAIN_PRE, IPT_RULE_IGNORE_PORTS)?;
        let mark = self.so_mark.to_string();
        ipt.append(
            TABLE,
            CHAIN_PRE,
            &["-m", "mark", "--mark", &mark, "-j", "RETURN"],
        )?;
        for ignore in &self.ignore_marks {
            ipt.append(
                TABLE,
                CHAIN_PRE,
                &["-m", "mark", "--mark", ignore, "-j", "RETURN"],
            )?;
        }
        for fake in FAKE_IPS {
            ipt.append(TABLE, CHAIN_PRE, &["-d", fake, "-j", "RETURN"])?;
        }
        let tproxy_mark = self.tproxy_fw_mark.to_string();
        let port = self.base.cfg.port.to_string();
        ipt.append(
            TABLE,
            CHAIN_PRE,
            &[
                "-p",
                "tcp",
                "-m",
                "mark",
                "--mark",
                &tproxy_mark,
                "-j",
                "TPROXY",
                "--on-ip",
                "127.0.0.1",
                "--on-port",
                &port,
            ],
        )?;
        ipt.append(
            TABLE,
            CHAIN_PRE,
            &[
                "-p",
                "tcp",
                "-j",
                "TPROXY",
                "--on-ip",
                "127.0.0.1",
                "--on-port",
                &port,
                "--tproxy-mark",
                &tproxy_mark,
            ],
        )?;
        // OUTPUT chain
        ipt.append(TABLE, CHAIN_OUT, IPT_RULE_IGNORE_REPLY)?;
        if !self.include_lan_routes {
            ipt.append(TABLE, CHAIN_OUT, IPT_RULE_IGNORE_LAN)?;
        }
        ipt.append(TABLE, CHAIN_OUT, IPT_RULE_IGNORE_IP)?;
        ipt.append(TABLE, CHAIN_OUT, IPT_RULE_IGNORE_PORTS)?;
        ipt.append(
            TABLE,
            CHAIN_OUT,
            &["-m", "mark", "--mark", &mark, "-j", "RETURN"],
        )?;
        let inject_mark = SO_INJECT_MARK.to_string();
        ipt.append(
            TABLE,
            CHAIN_OUT,
            &["-m", "mark", "--mark", &inject_mark, "-j", "RETURN"],
        )?;
        for fake in FAKE_IPS {
            ipt.append(TABLE, CHAIN_OUT, &["-d", fake, "-j", "RETURN"])?;
        }
        for gid in ua3f_netfilter::skip_gids().split(',') {
            let gid = gid.trim();
            if gid.is_empty() {
                continue;
            }
            ipt.append(
                TABLE,
                CHAIN_OUT,
                &["-m", "owner", "--gid-owner", gid, "-j", "RETURN"],
            )?;
        }
        let gid = unsafe { libc::getgid() }.to_string();
        ipt.append(
            TABLE,
            CHAIN_OUT,
            &[
                "-p",
                "tcp",
                "-m",
                "owner",
                "--gid-owner",
                &gid,
                "-j",
                "MARK",
                "--set-mark",
                &tproxy_mark,
            ],
        )?;
        ipt.append(
            TABLE,
            CHAIN_OUT,
            &["-p", "tcp", "-j", "MARK", "--set-mark", &tproxy_mark],
        )?;
        Ok(())
    }

    fn ipt_cleanup(&self, fw: &Firewall) -> Result<(), NetfilterError> {
        fw.delete_tproxy_route(self.tproxy_fw_mark, self.tproxy_route_table);
        let ipt = ua3f_netfilter::Iptables::new(fw.runner());
        let _ = ipt.delete(TABLE, JUMP_POINT_PRE, &["-p", "tcp", "-j", CHAIN_PRE]);
        let _ = ipt.delete(TABLE, JUMP_POINT_OUT, &["-p", "tcp", "-j", CHAIN_OUT]);
        let _ = ipt.delete(TABLE, JUMP_POINT_PRE, &["-p", "tcp", "-j", CHAIN_SIDECAR]);
        ipt.clear_and_delete_chain(TABLE, CHAIN_PRE);
        ipt.clear_and_delete_chain(TABLE, CHAIN_OUT);
        ipt.clear_and_delete_chain(TABLE, CHAIN_SIDECAR);
        let _ = ipt.ipset_destroy(LANSET);
        Ok(())
    }
}

impl Server for TproxyServer {
    fn start(&mut self) -> Result<(), ServerError> {
        if let Err(error) = self.start_inner() {
            // A listener or accept-loop failure after `Firewall.Setup` must
            // not leave the TPROXY rules/routes installed.
            let _ = self.close();
            return Err(error);
        }
        Ok(())
    }

    fn close(&mut self) -> Result<(), ServerError> {
        let _ = self.firewall.cleanup(self);
        if let Some(task) = self.watch_task.take() {
            task.abort();
        }
        if let Some(task) = self.accept_task.take() {
            task.abort();
        }
        self.done = None;
        self.listener = None;
        Ok(())
    }

    fn restart(&mut self, cfg: &Config) -> Result<Box<dyn Server>, ServerError> {
        let new_rewriter = new_rewriter(cfg, Some(self.base.recorder.clone()))
            .map_err(|error| ServerError::Message(error.to_string()))?;
        let new_middle_man = MiddleMan::new(cfg)
            .map_err(|error| ServerError::Message(format!("mitm.NewMiddleMan: {error}")))?
            .map(Arc::new);
        // Go `Restart` hands the bound listener to the replacement, then
        // closes the old server (firewall cleanup, accept loop stopped) and
        // starts the new one.
        let inherited_listener = self.listener.take();
        Server::close(self)?;
        let mut new_server = Self::with_runner(
            Arc::new(cfg.clone()),
            new_rewriter,
            self.base.recorder.clone(),
            new_middle_man,
            self.firewall.runner().clone(),
        )
        .with_sockmap(self.base.sockmap.clone());
        new_server.listener = inherited_listener;
        new_server.start()?;
        Ok(Box::new(new_server))
    }

    fn rewriter(&self) -> Option<Arc<dyn Rewriter>> {
        Some(self.base.rewriter.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ua3f_netfilter::MockRunner;

    #[test]
    fn nft_setup_contains_tproxy_rules() {
        let mock: Arc<MockRunner> = Arc::new(MockRunner::new());
        let runner: Arc<dyn Runner> = mock.clone();
        let cfg = Config {
            port: 1126,
            ..Default::default()
        };
        let recorder = Arc::new(Recorder::new());
        let rewriter = new_rewriter(&cfg, Some(recorder.clone())).expect("rewriter");
        let server = TproxyServer::with_runner_and_backend(
            Arc::new(cfg),
            rewriter,
            recorder,
            None,
            runner,
            Some(Backend::Nft),
        );
        let firewall = server.firewall().clone();
        firewall
            .setup(&server.base_config(), &server)
            .expect("setup");
        let script = mock
            .invocations()
            .iter()
            .filter_map(|invocation| invocation.stdin.clone())
            .collect::<Vec<String>>()
            .join("\n");
        assert!(mock
            .command_lines()
            .contains(&"ip rule add fwmark 457 table 457".to_string()));
        assert!(script.contains("tproxy ip to 127.0.0.1:1126 counter accept"));
        assert!(script.contains("tproxy ip6 to [::1]:1126 counter accept"));
        assert!(script.contains("mark set 457"));
    }

    #[test]
    fn bind_failure_rolls_back_the_firewall() {
        let occupied = std::net::TcpListener::bind("0.0.0.0:0").expect("occupy port");
        let port = occupied.local_addr().expect("addr").port();
        let mock: Arc<MockRunner> = Arc::new(MockRunner::new());
        let runner: Arc<dyn Runner> = mock.clone();
        let cfg = Config {
            port: i32::from(port),
            ..Default::default()
        };
        let recorder = Arc::new(Recorder::new());
        let rewriter = new_rewriter(&cfg, Some(recorder.clone())).expect("rewriter");
        let mut server = TproxyServer::with_runner_and_backend(
            Arc::new(cfg),
            rewriter,
            recorder,
            None,
            runner,
            Some(Backend::Nft),
        );
        let result = Server::start(&mut server);
        assert!(result.is_err(), "port {port} must still be occupied");
        drop(occupied);
        let scripts = mock
            .invocations()
            .iter()
            .filter_map(|invocation| invocation.stdin.clone())
            .collect::<Vec<String>>()
            .join("\n");
        assert!(
            scripts.contains("delete table inet UA3F"),
            "cleanup must run after a failed bind: {scripts}"
        );
    }

    #[test]
    fn listen_backlog_reads_and_validates_somaxconn() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("somaxconn");
        let path = path.to_str().expect("path");

        std::fs::write(path, "2048\n").expect("write somaxconn");
        assert_eq!(listen_backlog_from(path), 2048);

        // Go's `dtoi` accepts values below 0xFFFFFF; listen(2) clamps larger
        // positive values to the kernel somaxconn.
        std::fs::write(path, "70000\n").expect("write somaxconn");
        assert_eq!(listen_backlog_from(path), 70000);
        for too_large in ["16777215\n", "2147483648\n"] {
            std::fs::write(path, too_large).expect("write somaxconn");
            assert_eq!(
                listen_backlog_from(path),
                FALLBACK_LISTEN_BACKLOG,
                "Go dtoi rejects {too_large:?}"
            );
        }

        // 0, negative and unparseable values fall back to Linux SOMAXCONN.
        for invalid in ["0\n", "-1\n", "nonsense\n"] {
            std::fs::write(path, invalid).expect("write somaxconn");
            assert_eq!(
                listen_backlog_from(path),
                FALLBACK_LISTEN_BACKLOG,
                "invalid value {invalid:?}"
            );
        }

        assert_eq!(
            listen_backlog_from("/nonexistent/somaxconn"),
            FALLBACK_LISTEN_BACKLOG
        );
        assert_eq!(FALLBACK_LISTEN_BACKLOG, 128);
        assert!(listen_backlog() > 0);
    }
}
