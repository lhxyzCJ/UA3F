//! Port of `internal/server/desync`: TCP desynchronization tricks.
//!
//! Two independent NFQUEUE programs:
//! * reorder — splits the first payload bytes into two segments out of order;
//! * inject — injects a fake third-handshake packet with a low TTL so DPI sees
//!   a different fingerprint.
//!
//! The inject path sends raw IP packets through an `IPPROTO_RAW` socket marked
//! with `SO_INJECT_MARK` so the firewall rules skip it.

use std::io;
use std::io::Read;
use std::net::IpAddr;
use std::os::fd::RawFd;
use std::sync::Arc;

use ua3f_core::common::wire::{encode_ip_tcp, Ipv4Header, Ipv6Header, TcpHeader};
use ua3f_core::common::{Packet, Restartable, Rewriter, Server, ServerError};
use ua3f_core::config::Config;
use ua3f_netfilter::{
    Backend, Firewall, FirewallHooks, NetfilterError, Nft, Runner, SystemRunner,
    DESYNC_INJECT_QUEUE, DESYNC_REORDER_QUEUE, LANSET, SKIP_PORTS,
};

use crate::base::SO_INJECT_MARK;
use crate::nfq::{NfqVerdict, NfqueueServer, PacketHandler};

const TABLE: &str = "mangle";
/// Go's desync firewall owns its own nftables table (unlike the main modes,
/// which share `inet UA3F`).
const NFT_TABLE: &str = "UA3F_DESYNC";
const REORDER_CHAIN: &str = "UA3F_REORDER_DESYNC";
const INJECT_CHAIN: &str = "UA3F_INJECT_DESYNC";
const JUMP_POINT: &str = "POSTROUTING";
const INJECT_JUMP_POINT: &str = "PREROUTING";

/// Dedicated `inet UA3F_DESYNC` table (`desync.New`'s
/// `knftables.Table{Name: "UA3F_DESYNC", Family: inet}`).
///
/// `ua3f_netfilter::Firewall` has no `with_table` constructor yet (it always
/// defaults to `inet UA3F`), so the desync setup/cleanup hooks construct
/// `Nft` against this table explicitly. Both the setup transaction and the
/// cleanup delete therefore target `UA3F_DESYNC` without touching the main
/// server's `UA3F` table.
fn desync_nft_table() -> ua3f_netfilter::NftTable {
    ua3f_netfilter::NftTable {
        name: NFT_TABLE.to_string(),
        family: "inet".to_string(),
    }
}

/// `desync.Server`.
pub struct DesyncServer {
    cfg: Arc<Config>,
    firewall: Arc<Firewall>,
    reorder_nfq: NfqueueServer,
    inject_nfq: NfqueueServer,
    desync_ports: Vec<u16>,
    reorder_bytes: u32,
    reorder_packets: u32,
    inject_ttl: u8,
    inject_mark: i32,
    raw_fd4: RawFd,
    raw_fd6: RawFd,
    random_data: [u8; 64],
}

impl DesyncServer {
    pub fn new(cfg: Arc<Config>) -> Self {
        Self::with_runner(cfg, Arc::new(SystemRunner))
    }

    pub fn with_runner(cfg: Arc<Config>, runner: Arc<dyn Runner>) -> Self {
        Self::with_runner_and_backend(cfg, runner, None)
    }

    pub fn with_runner_and_backend(
        cfg: Arc<Config>,
        runner: Arc<dyn Runner>,
        backend: Option<Backend>,
    ) -> Self {
        let firewall = match backend {
            Some(backend) => Firewall::with_backend(runner, backend),
            None => Firewall::new(runner),
        };
        let desync_ports = match parse_ports(&cfg.desync.desync_ports) {
            Ok(ports) => ports,
            Err(error) => {
                // Go logs `parsePorts` failures and keeps the empty list.
                log::error!("parsePorts error={error}");
                Vec::new()
            }
        };
        let reorder_bytes = if cfg.desync.reorder_bytes > 0 {
            cfg.desync.reorder_bytes
        } else {
            1500
        };
        let reorder_packets = if cfg.desync.reorder_packets > 0 {
            cfg.desync.reorder_packets
        } else {
            2 + 3 * 2
        };
        let inject_ttl = if cfg.desync.inject_ttl > 0 {
            cfg.desync.inject_ttl
        } else {
            3
        };
        Self {
            cfg,
            firewall: Arc::new(firewall),
            reorder_nfq: NfqueueServer::new(DESYNC_REORDER_QUEUE),
            inject_nfq: NfqueueServer::new(DESYNC_INJECT_QUEUE),
            desync_ports,
            reorder_bytes,
            reorder_packets,
            inject_ttl,
            inject_mark: SO_INJECT_MARK,
            raw_fd4: -1,
            raw_fd6: -1,
            random_data: [0u8; 64],
        }
    }

    pub fn firewall(&self) -> &Arc<Firewall> {
        &self.firewall
    }

    pub fn base_config(&self) -> Arc<Config> {
        self.cfg.clone()
    }

    /// `parsePorts`.
    pub fn desync_ports(&self) -> &[u16] {
        &self.desync_ports
    }

    fn open_raw_sockets(&mut self) -> io::Result<()> {
        // Match Go's `rand.Read` log-and-continue: an unavailable urandom
        // leaves `random_data` zero-filled. Reading before opening the raw
        // sockets also guarantees there is nothing to leak on failure.
        self.random_data = read_random();
        let fd4 = create_raw_socket(libc::AF_INET)?;
        if let Err(error) = configure_raw_socket(fd4, self.inject_mark) {
            unsafe { libc::close(fd4) };
            return Err(error);
        }
        self.raw_fd4 = fd4;
        match create_raw_socket(libc::AF_INET6) {
            Ok(fd6) => {
                if let Err(error) = configure_raw_socket(fd6, self.inject_mark) {
                    // Go returns an error when SO_MARK fails on an IPv6
                    // socket that was successfully created; close both fds.
                    unsafe { libc::close(fd6) };
                    self.close_raw_sockets();
                    return Err(error);
                }
                self.raw_fd6 = fd6;
            }
            Err(error) => {
                // Go ignores an IPv6 socket creation error and keeps using
                // the IPv4 path.
                log::error!("open ipv6 raw socket error={error}");
                self.raw_fd6 = -1;
            }
        }
        Ok(())
    }

    fn start_inner(&mut self) -> Result<(), ServerError> {
        self.firewall
            .setup(&self.cfg, self)
            .map_err(|error| ServerError::Message(error.to_string()))?;
        if self.cfg.desync.reorder {
            self.reorder_nfq.set_handler(Arc::new(handle_reorder));
            self.reorder_nfq.start()?;
        }
        if self.cfg.desync.inject {
            self.open_raw_sockets()?;
            let state = Arc::new(InjectState {
                inject_ttl: self.inject_ttl,
                check_ttl: self.cfg.desync.inject_ttl,
                raw_fd4: self.raw_fd4,
                raw_fd6: self.raw_fd6,
                random_data: self.random_data,
            });
            let handler: PacketHandler =
                Arc::new(move |packet: &mut Packet| handle_inject(packet, &state));
            self.inject_nfq.set_handler(handler);
            self.inject_nfq.start()?;
        }
        log::info!(
            "TCP Desync server started reorder_bytes={} reorder_packets={} inject_ttl={}",
            self.reorder_bytes,
            self.reorder_packets,
            self.inject_ttl
        );
        Ok(())
    }

    fn close_raw_sockets(&mut self) {
        if self.raw_fd4 >= 0 {
            unsafe { libc::close(self.raw_fd4) };
            self.raw_fd4 = -1;
        }
        if self.raw_fd6 >= 0 {
            unsafe { libc::close(self.raw_fd6) };
            self.raw_fd6 = -1;
        }
    }
}

fn parse_ports(value: &str) -> Result<Vec<u16>, String> {
    let mut ports = Vec::new();
    for part in value.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let port: u16 = part
            .parse()
            .map_err(|error| format!("invalid port {part:?}: {error}"))?;
        ports.push(port);
    }
    Ok(ports)
}

fn create_raw_socket(domain: i32) -> io::Result<RawFd> {
    let fd = unsafe { libc::socket(domain, libc::SOCK_RAW, libc::IPPROTO_RAW) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(fd)
}

/// Configure the inject socket like Go's `Start`: `SO_MARK` is mandatory
/// (otherwise injected packets can be caught by our own TPROXY/REDIRECT/
/// desync rules), while `SO_PRIORITY` and `SO_RCVBUF` are best-effort.
fn configure_raw_socket(fd: RawFd, mark: i32) -> io::Result<()> {
    setsockopt_int(fd, libc::SO_MARK, mark)
        .map_err(|error| io::Error::new(error.kind(), format!("setsockopt SO_MARK: {error}")))?;
    if let Err(error) = setsockopt_int(fd, libc::SO_PRIORITY, 7) {
        log::error!("setsockopt SO_PRIORITY error={error}");
    }
    if let Err(error) = setsockopt_int(fd, libc::SO_RCVBUF, 128) {
        log::error!("setsockopt SO_RCVBUF error={error}");
    }
    Ok(())
}

fn setsockopt_int(fd: RawFd, name: libc::c_int, value: i32) -> io::Result<()> {
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            name,
            &value as *const libc::c_int as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn read_random() -> [u8; 64] {
    read_random_or_zeroes("/dev/urandom")
}

/// Go's `crypto/rand.Read` failure is logged and startup continues with the
/// zero-filled buffer.
fn read_random_or_zeroes(path: &str) -> [u8; 64] {
    match read_random_from(path) {
        Ok(data) => data,
        Err(error) => {
            log::error!("rand.Read error={error}");
            [0u8; 64]
        }
    }
}

fn read_random_from(path: &str) -> io::Result<[u8; 64]> {
    let mut data = [0u8; 64];
    let mut file = std::fs::File::open(path)?;
    file.read_exact(&mut data)?;
    Ok(data)
}

/// `ReorderPacket`.
pub fn handle_reorder(packet: &mut Packet) -> NfqVerdict {
    if packet.tcp.flags & TcpHeader::FIN != 0 || packet.payload.len() <= 1 {
        return NfqVerdict::accept();
    }
    match packet.serialize_with_desync() {
        Ok(bytes) => NfqVerdict {
            payload: Some(bytes),
            ct_mark: None,
            accept: true,
        },
        Err(error) => {
            log::error!("packet.SerializeWithDesync error={error}");
            NfqVerdict::accept()
        }
    }
}

/// `checkTTL`.
pub fn check_ttl(packet: &Packet, inject_ttl: u8) -> bool {
    let ttl = if packet.is_ipv6 {
        packet
            .ipv6
            .as_ref()
            .map(|header| header.hop_limit)
            .unwrap_or(0)
    } else {
        packet.ipv4.as_ref().map(|header| header.ttl).unwrap_or(0)
    };
    let distance = if ttl <= 64 {
        64 - ttl
    } else if ttl <= 128 {
        128 - ttl
    } else {
        255 - ttl
    };
    inject_ttl <= distance
}

struct InjectState {
    /// TTL written into the injected header (effective value, default 3).
    inject_ttl: u8,
    /// Raw `desync.inject-ttl` value; `0` disables the TTL-distance check.
    check_ttl: u8,
    raw_fd4: RawFd,
    raw_fd6: RawFd,
    random_data: [u8; 64],
}

/// `InjectPacket`.
fn handle_inject(packet: &mut Packet, state: &InjectState) -> NfqVerdict {
    if !check_ttl(packet, state.check_ttl) {
        log::debug!(
            "Packet TTL too high, skipping injection src={} dst={}",
            packet.src_addr,
            packet.dst_addr
        );
        return NfqVerdict::accept();
    }
    let new_tcp = TcpHeader {
        src_port: packet.tcp.dst_port,
        dst_port: packet.tcp.src_port,
        seq: packet.tcp.ack,
        ack: packet.tcp.seq.wrapping_add(1),
        data_offset: 5,
        ns: false,
        flags: TcpHeader::ACK | TcpHeader::PSH,
        window: 65535,
        checksum: 0,
        urgent: 0,
        options: Vec::new(),
    };
    if packet.is_ipv6 {
        let Some(ip6) = packet.ipv6.as_ref() else {
            return NfqVerdict::accept();
        };
        let new_ip6 = Ipv6Header {
            version: 6,
            traffic_class: 0,
            flow_label: 0,
            payload_length: 0,
            next_header: ua3f_core::common::wire::PROTO_TCP,
            hop_limit: state.inject_ttl,
            src: ip6.dst,
            dst: ip6.src,
        };
        let payload = match encode_ip_tcp(None, Some(&new_ip6), &new_tcp, &state.random_data) {
            Ok(payload) => payload,
            Err(error) => {
                log::error!("serialize ipv6 packet error={error}");
                return NfqVerdict::accept();
            }
        };
        if state.raw_fd6 >= 0 {
            send_raw(state.raw_fd6, &payload, IpAddr::V6(ip6.src));
        }
    } else {
        let Some(ip4) = packet.ipv4.as_ref() else {
            return NfqVerdict::accept();
        };
        let new_ip4 = Ipv4Header {
            version: 4,
            ihl: 5,
            tos: 0,
            total_length: 0,
            identification: 0,
            flags_fragment: 0,
            ttl: state.inject_ttl,
            protocol: ua3f_core::common::wire::PROTO_TCP,
            checksum: 0,
            src: ip4.dst,
            dst: ip4.src,
            options: Vec::new(),
        };
        let payload = match encode_ip_tcp(Some(&new_ip4), None, &new_tcp, &state.random_data) {
            Ok(payload) => payload,
            Err(error) => {
                log::error!("serialize ipv4 packet error={error}");
                return NfqVerdict::accept();
            }
        };
        if state.raw_fd4 >= 0 {
            send_raw(state.raw_fd4, &payload, IpAddr::V4(ip4.src));
        }
    }
    NfqVerdict::accept()
}

fn send_raw(fd: RawFd, packet: &[u8], destination: IpAddr) {
    let rc = match destination {
        IpAddr::V4(ip) => {
            let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
            addr.sin_family = libc::AF_INET as libc::sa_family_t;
            addr.sin_addr.s_addr = u32::from_ne_bytes(ip.octets());
            unsafe {
                libc::sendto(
                    fd,
                    packet.as_ptr() as *const libc::c_void,
                    packet.len(),
                    0,
                    &addr as *const libc::sockaddr_in as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                )
            }
        }
        IpAddr::V6(ip) => {
            let mut addr: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
            addr.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            addr.sin6_addr.s6_addr = ip.octets();
            unsafe {
                libc::sendto(
                    fd,
                    packet.as_ptr() as *const libc::c_void,
                    packet.len(),
                    0,
                    &addr as *const libc::sockaddr_in6 as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                )
            }
        }
    };
    if rc < 0 {
        log::error!("InjectPacket sendto error={}", io::Error::last_os_error());
    }
}

impl FirewallHooks for DesyncServer {
    fn nft_setup(&self, fw: &Firewall, _cfg: &Config) -> Result<(), NetfilterError> {
        let table = desync_nft_table();
        let nft = Nft::new(fw.runner(), table.clone());
        let mut lines: Vec<String> = vec![format!("add table {} {}", table.family, table.name)];
        if self.cfg.desync.reorder {
            lines.push(format!(
                "add chain {} {} DESYNC_REORDER_QUEUE {{ type filter hook postrouting priority mangle - 30; }}",
                table.family, table.name
            ));
            let mut rules = vec![ua3f_netfilter::nft_rule_ignore_ports()];
            rules.push(format!("mark {} counter return", self.inject_mark));
            if !self.desync_ports.is_empty() {
                let ports = join_ports(&self.desync_ports);
                rules.push(format!(
                    "meta l4proto tcp tcp dport != {{ {ports} }} counter return"
                ));
            }
            rules.push(format!(
                "meta l4proto tcp ct state established ct direction original ip length > 41 ct bytes < {} ct packets < {} counter queue num {} bypass",
                self.reorder_bytes,
                self.reorder_packets,
                self.reorder_nfq.queue_num()
            ));
            for rule in rules {
                lines.push(format!(
                    "add rule {} {} DESYNC_REORDER_QUEUE {}",
                    table.family, table.name, rule
                ));
            }
        }
        if self.cfg.desync.inject {
            nft.add_lan_ip(&mut lines);
            nft.add_lan_ip6(&mut lines);
            lines.push(format!(
                "add chain {} {} DESYNC_INJECT_QUEUE {{ type filter hook prerouting priority mangle - 30; }}",
                table.family, table.name
            ));
            let mut rules = vec![
                format!("ip saddr @{LANSET} return"),
                format!("ip6 saddr @{LANSET}_6 return"),
                format!("tcp sport {{ {SKIP_PORTS} }} return"),
            ];
            if !self.desync_ports.is_empty() {
                let ports = join_ports(&self.desync_ports);
                rules.push(format!(
                    "meta l4proto tcp tcp sport != {{ {ports} }} counter return"
                ));
            }
            rules.push(format!(
                "meta l4proto tcp ct direction reply tcp flags syn,ack / syn,ack counter queue num {} bypass",
                self.inject_nfq.queue_num()
            ));
            for rule in rules {
                lines.push(format!(
                    "add rule {} {} DESYNC_INJECT_QUEUE {}",
                    table.family, table.name, rule
                ));
            }
        }
        nft.run_script(&lines)
    }

    fn nft_cleanup(&self, fw: &Firewall) -> Result<(), NetfilterError> {
        Nft::new(fw.runner(), desync_nft_table()).delete_table()
    }

    fn ipt_setup(&self, fw: &Firewall, _cfg: &Config) -> Result<(), NetfilterError> {
        let ipt = ua3f_netfilter::Iptables::new(fw.runner());
        if self.cfg.desync.reorder {
            ipt.new_chain(TABLE, REORDER_CHAIN)?;
            ipt.append(TABLE, JUMP_POINT, &["-p", "tcp", "-j", REORDER_CHAIN])?;
            let inject_mark = self.inject_mark.to_string();
            ipt.append(
                TABLE,
                REORDER_CHAIN,
                &["-m", "mark", "--mark", &inject_mark, "-j", "RETURN"],
            )?;
            if !self.desync_ports.is_empty() {
                let ports = join_ports(&self.desync_ports);
                ipt.append(
                    TABLE,
                    REORDER_CHAIN,
                    &[
                        "-p",
                        "tcp",
                        "-m",
                        "multiport",
                        "!",
                        "--dports",
                        &ports,
                        "-j",
                        "RETURN",
                    ],
                )?;
            }
            let bytes = self.reorder_bytes.to_string();
            let packets = self.reorder_packets.to_string();
            let queue = self.reorder_nfq.queue_num().to_string();
            ipt.append(
                TABLE,
                REORDER_CHAIN,
                &[
                    "-p",
                    "tcp",
                    "-m",
                    "conntrack",
                    "--ctdir",
                    "ORIGINAL",
                    "--ctstate",
                    "ESTABLISHED",
                    "-m",
                    "connbytes",
                    "--connbytes-dir",
                    "original",
                    "--connbytes-mode",
                    "bytes",
                    "--connbytes",
                    &format!("0:{bytes}"),
                    "-m",
                    "connbytes",
                    "--connbytes-dir",
                    "original",
                    "--connbytes-mode",
                    "packets",
                    "--connbytes",
                    &format!("0:{packets}"),
                    "-m",
                    "length",
                    "--length",
                    "41:0xffff",
                    "-j",
                    "NFQUEUE",
                    "--queue-num",
                    &queue,
                    "--queue-bypass",
                ],
            )?;
        }
        if self.cfg.desync.inject {
            ipt.new_chain(TABLE, INJECT_CHAIN)?;
            ipt.append(TABLE, INJECT_JUMP_POINT, &["-p", "tcp", "-j", INJECT_CHAIN])?;
            if !self.desync_ports.is_empty() {
                let ports = join_ports(&self.desync_ports);
                ipt.append(
                    TABLE,
                    INJECT_CHAIN,
                    &[
                        "-p",
                        "tcp",
                        "-m",
                        "multiport",
                        "!",
                        "--sports",
                        &ports,
                        "-j",
                        "RETURN",
                    ],
                )?;
            }
            let queue = self.inject_nfq.queue_num().to_string();
            ipt.append(
                TABLE,
                INJECT_CHAIN,
                &[
                    "-p",
                    "tcp",
                    "--tcp-flags",
                    "SYN,ACK",
                    "SYN,ACK",
                    "-m",
                    "conntrack",
                    "--ctdir",
                    "REPLY",
                    "-j",
                    "NFQUEUE",
                    "--queue-num",
                    &queue,
                    "--queue-bypass",
                ],
            )?;
        }
        Ok(())
    }

    fn ipt_cleanup(&self, fw: &Firewall) -> Result<(), NetfilterError> {
        let ipt = ua3f_netfilter::Iptables::new(fw.runner());
        let _ = ipt.delete(TABLE, JUMP_POINT, &["-p", "tcp", "-j", REORDER_CHAIN]);
        let _ = ipt.delete(TABLE, INJECT_JUMP_POINT, &["-p", "tcp", "-j", INJECT_CHAIN]);
        ipt.clear_and_delete_chain(TABLE, REORDER_CHAIN);
        ipt.clear_and_delete_chain(TABLE, INJECT_CHAIN);
        Ok(())
    }
}

fn join_ports(ports: &[u16]) -> String {
    ports
        .iter()
        .map(|port| port.to_string())
        .collect::<Vec<String>>()
        .join(",")
}

impl Server for DesyncServer {
    fn start(&mut self) -> Result<(), ServerError> {
        if !self.cfg.desync.reorder && !self.cfg.desync.inject {
            return Ok(());
        }
        if let Err(error) = self.start_inner() {
            // Any failure after `Firewall.Setup` must remove the installed
            // rules and close the queues/raw sockets opened so far.
            let _ = Server::close(self);
            return Err(error);
        }
        Ok(())
    }

    fn close(&mut self) -> Result<(), ServerError> {
        let _ = self.firewall.cleanup(self);
        if self.cfg.desync.reorder {
            self.reorder_nfq.close();
        }
        if self.cfg.desync.inject {
            self.inject_nfq.close();
            self.close_raw_sockets();
        }
        Ok(())
    }

    fn restart(&mut self, cfg: &Config) -> Result<Box<dyn Server>, ServerError> {
        Server::close(self)?;
        let mut new_server =
            Self::with_runner(Arc::new(cfg.clone()), self.firewall.runner().clone());
        new_server.start()?;
        Ok(Box::new(new_server))
    }

    fn rewriter(&self) -> Option<Arc<dyn Rewriter>> {
        None
    }
}

impl Restartable for DesyncServer {
    fn restart(&mut self, cfg: &Config) -> Result<Box<dyn Restartable>, ServerError> {
        // Go closes the old server first: its firewall cleanup must run before
        // the replacement installs rules under the same table/chain names.
        Server::close(self)?;
        let mut new_server =
            Self::with_runner(Arc::new(cfg.clone()), self.firewall.runner().clone());
        new_server.start()?;
        Ok(Box::new(new_server))
    }

    fn close(&mut self) -> Result<(), ServerError> {
        Server::close(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ua3f_netfilter::MockRunner;

    fn build(reorder: bool, inject: bool) -> (DesyncServer, Arc<MockRunner>) {
        let mock = Arc::new(MockRunner::new());
        let runner: Arc<dyn Runner> = mock.clone();
        let mut cfg = Config::default();
        cfg.desync.reorder = reorder;
        cfg.desync.inject = inject;
        let server =
            DesyncServer::with_runner_and_backend(Arc::new(cfg), runner, Some(Backend::Ipt));
        (server, mock)
    }

    /// Compare an iptables command ignoring the optional `--wait` suffix
    /// (go-iptables appends it when supported).
    fn has_command(lines: &[String], expected: &str) -> bool {
        lines
            .iter()
            .any(|line| line.strip_suffix(" --wait").unwrap_or(line) == expected)
    }

    #[test]
    fn iptables_setup_queues_reorder_and_inject() {
        let (server, mock) = build(true, true);
        let firewall = server.firewall().clone();
        firewall
            .setup(&server.base_config(), &server)
            .expect("setup");
        let lines = mock.command_lines();
        assert!(has_command(
            &lines,
            "iptables -t mangle -N UA3F_REORDER_DESYNC"
        ));
        assert!(has_command(
            &lines,
            "iptables -t mangle -A POSTROUTING -p tcp -j UA3F_REORDER_DESYNC"
        ));
        assert!(has_command(
            &lines,
            "iptables -t mangle -N UA3F_INJECT_DESYNC"
        ));
        assert!(lines
            .iter()
            .any(|line| line.contains("--queue-num 10901 --queue-bypass")));
        assert!(lines
            .iter()
            .any(|line| line.contains("--queue-num 10902 --queue-bypass")));
    }

    #[test]
    fn nft_setup_and_cleanup_use_the_dedicated_desync_table() {
        let mock = Arc::new(MockRunner::new());
        let runner: Arc<dyn Runner> = mock.clone();
        let mut cfg = Config::default();
        cfg.desync.reorder = true;
        cfg.desync.inject = true;
        let server =
            DesyncServer::with_runner_and_backend(Arc::new(cfg), runner, Some(Backend::Nft));
        let firewall = server.firewall().clone();
        firewall
            .setup(&server.base_config(), &server)
            .expect("setup");

        let setup = mock
            .invocations()
            .iter()
            .filter_map(|invocation| invocation.stdin.clone())
            .collect::<Vec<String>>()
            .join("\n");
        assert!(
            setup
                .lines()
                .any(|line| line == "add table inet UA3F_DESYNC"),
            "setup must create the desync table: {setup}"
        );
        assert!(
            !setup.lines().any(|line| line == "add table inet UA3F"),
            "setup must not create/modify the main table: {setup}"
        );
        assert!(
            !setup.lines().any(|line| line == "delete table inet UA3F"),
            "setup cleanup must not delete the main table: {setup}"
        );

        mock.clear();
        firewall.cleanup(&server).expect("cleanup");
        let cleanup = mock
            .invocations()
            .iter()
            .filter_map(|invocation| invocation.stdin.clone())
            .collect::<Vec<String>>()
            .join("\n");
        assert!(
            cleanup
                .lines()
                .any(|line| line == "delete table inet UA3F_DESYNC"),
            "cleanup must delete the desync table: {cleanup}"
        );
        assert!(
            !cleanup.lines().any(|line| line == "delete table inet UA3F"),
            "cleanup must not delete the main table: {cleanup}"
        );
    }

    #[test]
    fn read_random_reads_a_bounded_amount() {
        let data = read_random();
        assert_eq!(data.len(), 64);
        assert!(data.iter().any(|byte| *byte != 0));
    }

    #[test]
    fn read_random_failure_falls_back_to_zeroes() {
        let data = read_random_or_zeroes("/definitely/not/a/random/device");
        assert_eq!(data, [0u8; 64]);
    }

    #[test]
    fn invalid_desync_ports_keep_the_empty_fallback() {
        let mut cfg = Config::default();
        cfg.desync.desync_ports = "80,not-a-port".to_string();
        let server = DesyncServer::with_runner(Arc::new(cfg), Arc::new(MockRunner::new()));
        assert!(server.desync_ports().is_empty());
    }

    #[test]
    fn raw_socket_mark_failure_is_fatal() {
        use std::os::fd::AsRawFd;

        let file = std::fs::File::open("/dev/null").expect("open /dev/null");
        let error = configure_raw_socket(file.as_raw_fd(), SO_INJECT_MARK)
            .expect_err("a non-socket fd must fail SO_MARK");
        assert!(
            error.to_string().contains("SO_MARK"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn start_failure_cleans_up_the_firewall() {
        let (mut server, mock) = build(true, true);
        server
            .reorder_nfq
            .set_test_queue_failure(crate::nfq::TestQueueFailure::Conntrack);
        assert!(Server::start(&mut server).is_err());
        let lines = mock.command_lines();
        let cleanup_count = lines
            .iter()
            .filter(|line| {
                line.contains("iptables -t mangle -D POSTROUTING -p tcp -j UA3F_REORDER_DESYNC")
            })
            .count();
        assert!(
            cleanup_count >= 2,
            "cleanup must run at setup and after the failed start: {lines:?}"
        );
    }

    #[test]
    fn raw_inject_ttl_zero_disables_the_distance_check() {
        let mut payload = vec![0u8; 40];
        payload[0] = 0x45;
        payload[2..4].copy_from_slice(&40u16.to_be_bytes());
        payload[8] = 64; // distance 0 to the next boundary
        payload[9] = 6;
        payload[32] = 0x50;
        let packet = Packet::new(ua3f_core::common::NfAttribute::new(payload)).expect("packet");
        assert!(!check_ttl(&packet, 3));
        assert!(check_ttl(&packet, 0));
    }

    #[test]
    fn parse_ports_accepts_comma_list() {
        assert_eq!(
            parse_ports("80, 443,8080").expect("ports"),
            vec![80, 443, 8080]
        );
        assert!(parse_ports("80,abc").is_err());
        assert_eq!(parse_ports("").expect("empty"), Vec::<u16>::new());
    }

    #[test]
    fn ttl_check_matches_go() {
        let mut cfg = Config::default();
        cfg.desync.inject_ttl = 3;
        let mut payload = vec![0u8; 40];
        payload[0] = 0x45;
        payload[2..4].copy_from_slice(&40u16.to_be_bytes());
        payload[8] = 60;
        payload[9] = 6;
        payload[32] = 0x50;
        let packet = Packet::new(ua3f_core::common::NfAttribute::new(payload)).expect("packet");
        assert!(check_ttl(&packet, 3));
        assert!(!check_ttl(&packet, 5));
    }

    #[test]
    fn reorder_splits_payload_in_two() {
        let mut payload = vec![0u8; 20];
        payload[0] = 0x45;
        payload[2..4].copy_from_slice(&(20 + 20 + 8u16).to_be_bytes());
        payload[9] = 6;
        payload[12..16].copy_from_slice(&[10, 0, 0, 1]);
        payload[16..20].copy_from_slice(&[10, 0, 0, 2]);
        payload.extend_from_slice(&[0u8; 20]);
        payload[20] = 0x12;
        payload[21] = 0x34; // src port
        payload[22] = 0x00;
        payload[23] = 0x50; // dst port
        payload[24..28].copy_from_slice(&100u32.to_be_bytes()); // seq
        payload[32] = 0x50; // data offset
        payload.extend_from_slice(b"abcdefgh");
        let mut packet = Packet::new(ua3f_core::common::NfAttribute::new(payload)).expect("packet");
        let verdict = handle_reorder(&mut packet);
        let bytes = verdict.payload.expect("payload");
        let parsed = Packet::new(ua3f_core::common::NfAttribute::new(bytes)).expect("parsed");
        assert_eq!(parsed.tcp.seq, 104);
        assert_eq!(parsed.payload, b"efgh");
    }
}
