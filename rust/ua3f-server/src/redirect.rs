//! Port of `internal/server/redirect`: TPROXY-less transparent redirect mode.
//!
//! The kernel `REDIRECT` target delivers the connection to our listener; the
//! original destination is recovered with `SO_ORIGINAL_DST`, then a marked
//! socket dials the real server (mark 0xc9 is ignored by our own firewall
//! rules so the connection is not redirected again).

use std::io;
use std::net::IpAddr;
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
    interface_addrs, Backend, Firewall, FirewallHooks, NetfilterError, Nft, Runner, SystemRunner,
    IPT_RULE_IGNORE_BR_LAN, IPT_RULE_IGNORE_IP, IPT_RULE_IGNORE_LAN, IPT_RULE_IGNORE_PORTS,
    IPT_RULE_IGNORE_REPLY, LANSET, SKIP_IPSET,
};
use ua3f_rewrite::rewrite::new_rewriter;

use crate::base::{self, BaseServer, SO_MARK};
use crate::tproxy::listen_backlog;

const TABLE: &str = "nat";
const CHAIN: &str = "UA3F";
const JUMP_POINT: &str = "PREROUTING";

/// `redirect.Server`.
pub struct RedirectServer {
    base: BaseServer,
    firewall: Arc<Firewall>,
    listener: Option<std::net::TcpListener>,
    include_lan_routes: bool,
    so_mark: i32,
    done: Option<oneshot::Sender<()>>,
    accept_task: Option<JoinHandle<()>>,
    watch_task: Option<JoinHandle<()>>,
    skip_ip_rx: Option<mpsc::Receiver<IpAddr>>,
    loop_addrs: std::collections::HashSet<String>,
}

impl RedirectServer {
    /// Production constructor (system command runner).
    pub fn new(
        cfg: Arc<Config>,
        rewriter: Arc<dyn Rewriter>,
        recorder: Arc<Recorder>,
        middle_man: Option<Arc<MiddleMan>>,
    ) -> Self {
        Self::with_runner(cfg, rewriter, recorder, middle_man, Arc::new(SystemRunner))
    }

    /// Constructor with an injectable command runner (tests).
    pub fn with_runner(
        cfg: Arc<Config>,
        rewriter: Arc<dyn Rewriter>,
        recorder: Arc<Recorder>,
        middle_man: Option<Arc<MiddleMan>>,
        runner: Arc<dyn Runner>,
    ) -> Self {
        Self::with_runner_and_backend(cfg, rewriter, recorder, middle_man, runner, None)
    }

    /// Constructor with an injectable command runner and backend (tests).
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
            done: None,
            accept_task: None,
            watch_task: None,
            skip_ip_rx: Some(skip_ip_rx),
            loop_addrs: std::collections::HashSet::new(),
        }
    }

    /// Installs the shared BPF sockmap (Go passes `sm` to `redirect.New`).
    pub fn with_sockmap(mut self, sockmap: Option<Arc<Sockmap>>) -> Self {
        self.base.sockmap = sockmap;
        self
    }

    /// Firewall handle (tests).
    pub fn firewall(&self) -> &Arc<Firewall> {
        &self.firewall
    }

    /// Current configuration (tests).
    pub fn base_config(&self) -> Arc<Config> {
        self.base.cfg.clone()
    }

    fn bind(&mut self) -> io::Result<()> {
        // Go's `net.Listen` sets SO_REUSEADDR and uses the kernel-derived
        // `somaxconn` backlog; std's `TcpListener::bind` would hardcode 128.
        let socket = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        )?;
        socket.set_reuse_address(true)?;
        let port = u16::try_from(self.base.cfg.port).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid port {}", self.base.cfg.port),
            )
        })?;
        let addr = std::net::SocketAddr::from(([0, 0, 0, 0], port));
        socket.bind(&addr.into())?;
        socket.listen(listen_backlog())?;
        socket.set_nonblocking(true)?;
        let listener: std::net::TcpListener = socket.into();
        self.listener = Some(listener);
        Ok(())
    }

    fn build_loop_addrs(&mut self) -> io::Result<()> {
        let port = self.base.cfg.port;
        self.loop_addrs.clear();
        if let Ok(addrs) = interface_addrs() {
            for (ip, _) in addrs {
                if let IpAddr::V4(ip) = ip {
                    self.loop_addrs.insert(format!("{ip}:{port}"));
                }
            }
        }
        Ok(())
    }

    fn start_watch(&mut self) {
        let Some(mut skip_ip_rx) = self.skip_ip_rx.take() else {
            return;
        };
        let firewall = self.firewall.clone();
        let backend = firewall.backend();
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
                                if backend == Some(Backend::Nft) {
                                    if let Err(error) = firewall.add_skip_ip(ip) {
                                        log::warn!("NftAddSkipIP error={error}");
                                    }
                                } else if let Err(error) = firewall.add_skip_ip(ip) {
                                    log::warn!("IptAddSkipIP error={error}");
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
                        log::debug!(
                            "Accepted connection remote={remote} local={}",
                            stream.local_addr().map(|addr| addr.to_string()).unwrap_or_default()
                        );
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
        self.build_loop_addrs()?;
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
    let addr = match base::get_original_dst_addr(&stream) {
        Ok(addr) => addr,
        Err(error) => {
            log::error!(
                "base.GetOriginalDstAddr error={error} client={}",
                stream
                    .peer_addr()
                    .map(|addr| addr.to_string())
                    .unwrap_or_default()
            );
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

impl FirewallHooks for RedirectServer {
    fn nft_setup(&self, fw: &Firewall, _cfg: &Config) -> Result<(), NetfilterError> {
        let nft = Nft::new(fw.runner(), fw.table().clone());
        let table = fw.table();
        let mut lines: Vec<String> = Vec::new();
        lines.push(format!("add table {} {}", table.family, table.name));
        nft.add_lan_ip(&mut lines);
        nft.add_lan_ip6(&mut lines);
        nft.add_skip_ip(&mut lines);
        nft.add_skip_ip6(&mut lines);
        lines.push(format!(
            "add chain {} {} PREROUTING {{ type nat hook prerouting priority dstnat - 20; }}",
            table.family, table.name
        ));
        let rules = vec![
            ua3f_netfilter::nft_rule_ignore_not_br_lan(),
            ua3f_netfilter::nft_rule_ignore_not_tcp(),
            ua3f_netfilter::nft_rule_ignore_reply(),
        ];
        let mut rules = rules;
        if !self.include_lan_routes {
            rules.push(ua3f_netfilter::nft_rule_ignore_lan());
            rules.push(ua3f_netfilter::nft_rule_ignore_lan6());
        }
        rules.push(ua3f_netfilter::nft_rule_ignore_ip());
        rules.push(ua3f_netfilter::nft_rule_ignore_ip6());
        rules.push(ua3f_netfilter::nft_rule_ignore_ports());
        rules.push(format!("mark {} counter return", self.so_mark));
        rules.push(format!(
            "tcp dport != {{22}} counter redirect to :{}",
            self.base.cfg.port
        ));
        for rule in rules {
            lines.push(format!(
                "add rule {} {} PREROUTING {}",
                table.family, table.name, rule
            ));
        }
        nft.run_script(&lines)
    }

    fn nft_cleanup(&self, fw: &Firewall) -> Result<(), NetfilterError> {
        let nft = Nft::new(fw.runner(), fw.table().clone());
        nft.delete_table()
    }

    fn ipt_setup(&self, fw: &Firewall, _cfg: &Config) -> Result<(), NetfilterError> {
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
        ipt.new_chain(TABLE, CHAIN)?;
        ipt.insert(TABLE, JUMP_POINT, 1, &["-p", "tcp", "-j", CHAIN])?;
        ipt.append(TABLE, CHAIN, IPT_RULE_IGNORE_BR_LAN)?;
        ipt.append(TABLE, CHAIN, IPT_RULE_IGNORE_REPLY)?;
        if !self.include_lan_routes {
            ipt.append(TABLE, CHAIN, IPT_RULE_IGNORE_LAN)?;
        }
        ipt.append(TABLE, CHAIN, IPT_RULE_IGNORE_IP)?;
        ipt.append(TABLE, CHAIN, IPT_RULE_IGNORE_PORTS)?;
        let mark = self.so_mark.to_string();
        ipt.append(
            TABLE,
            CHAIN,
            &["-m", "mark", "--mark", &mark, "-j", "RETURN"],
        )?;
        let port = self.base.cfg.port.to_string();
        ipt.append(
            TABLE,
            CHAIN,
            &["-p", "tcp", "-j", "REDIRECT", "--to-ports", &port],
        )?;
        Ok(())
    }

    fn ipt_cleanup(&self, fw: &Firewall) -> Result<(), NetfilterError> {
        let ipt = ua3f_netfilter::Iptables::new(fw.runner());
        let _ = ipt.delete(TABLE, JUMP_POINT, &["-p", "tcp", "-j", CHAIN]);
        ipt.clear_and_delete_chain(TABLE, CHAIN);
        let _ = ipt.ipset_destroy(LANSET);
        let _ = ipt.ipset_destroy(SKIP_IPSET);
        Ok(())
    }
}

impl Server for RedirectServer {
    fn start(&mut self) -> Result<(), ServerError> {
        if let Err(error) = self.start_inner() {
            // A listener or accept-loop failure after `Firewall.Setup` must
            // not leave the REDIRECT rules installed.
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
    use std::sync::Mutex;

    use ua3f_netfilter::MockRunner;

    struct RecordingHooks {
        calls: Mutex<Vec<String>>,
    }

    impl FirewallHooks for RecordingHooks {
        fn nft_setup(&self, _fw: &Firewall, _cfg: &Config) -> Result<(), NetfilterError> {
            self.calls
                .lock()
                .expect("calls")
                .push("nft_setup".to_string());
            Ok(())
        }
        fn nft_cleanup(&self, _fw: &Firewall) -> Result<(), NetfilterError> {
            self.calls
                .lock()
                .expect("calls")
                .push("nft_cleanup".to_string());
            Ok(())
        }
        fn ipt_setup(&self, _fw: &Firewall, _cfg: &Config) -> Result<(), NetfilterError> {
            self.calls
                .lock()
                .expect("calls")
                .push("ipt_setup".to_string());
            Ok(())
        }
        fn ipt_cleanup(&self, _fw: &Firewall) -> Result<(), NetfilterError> {
            self.calls
                .lock()
                .expect("calls")
                .push("ipt_cleanup".to_string());
            Ok(())
        }
    }

    #[test]
    fn setup_dispatches_to_the_detected_backend() {
        let mock: Arc<dyn Runner> = Arc::new(MockRunner::new());
        let fw = Firewall::with_backend(mock, Backend::Nft);
        let hooks = RecordingHooks {
            calls: Mutex::new(Vec::new()),
        };
        fw.setup(&Config::default(), &hooks).expect("setup");
        let calls = hooks.calls.lock().expect("calls").clone();
        assert_eq!(calls.first().map(String::as_str), Some("nft_cleanup"));
        assert!(calls.contains(&"nft_setup".to_string()));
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
        let mut server = RedirectServer::with_runner_and_backend(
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
}
