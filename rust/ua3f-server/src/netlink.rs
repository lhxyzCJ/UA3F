//! Port of `internal/server/netlink`: L3 packet modification through a helper
//! NFQUEUE (TTL / TCP timestamp / initial window / IPv4 ID / QUIC block).
//!
//! When `l3-rewrite.bpf-offload` is enabled the same modifications are done by
//! the tc eBPF programs from [`ua3f_netfilter::bpf::tc`]; the firewall and
//! helper NFQUEUE are then bypassed, matching the Go `Server.Start` early
//! return.

use std::sync::Arc;

use ua3f_core::common::wire::TcpHeader;
use ua3f_core::common::{Packet, Restartable, Rewriter, Server, ServerError};
use ua3f_core::config::{Config, L3RewriteConfig};
use ua3f_netfilter::{
    bpf::Tc, Backend, Firewall, FirewallHooks, NetfilterError, Nft, Runner, SystemRunner,
    HELPER_QUEUE,
};

use crate::base::SO_INJECT_MARK;
use crate::nfq::{NfqVerdict, NfqueueServer as NfqServer, PacketHandler};

const TABLE: &str = "mangle";
const POSTROUTING: &str = "POSTROUTING";
const NFT_TABLE: &str = "UA3F_HELPER";

/// `internal/server/netlink.Server`.
pub struct NetlinkServer {
    cfg: Arc<Config>,
    firewall: Arc<Firewall>,
    nfq: NfqServer,
    /// Loaded only when `l3-rewrite.bpf-offload` is enabled; drops (detaches)
    /// every tc link on close.
    tc: Option<Tc>,
}

impl NetlinkServer {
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
        Self {
            cfg,
            firewall: Arc::new(firewall),
            nfq: NfqServer::new(HELPER_QUEUE),
            tc: None,
        }
    }

    pub fn firewall(&self) -> &Arc<Firewall> {
        &self.firewall
    }

    pub fn base_config(&self) -> Arc<Config> {
        self.cfg.clone()
    }

    fn l3(&self) -> L3RewriteConfig {
        self.cfg.l3_rewrite.clone()
    }
}

/// `clearTCPTimestamp`: drop TCP timestamp options (kind 8) and NOP/EOL.
pub fn clear_tcp_timestamp(tcp: &mut TcpHeader) -> bool {
    if tcp.options.is_empty() {
        return false;
    }
    let mut modified = false;
    let mut kept: Vec<u8> = Vec::with_capacity(tcp.options.len());
    let mut index = 0usize;
    while index < tcp.options.len() {
        let kind = tcp.options[index];
        if kind == 0 {
            break;
        }
        if kind == 1 {
            index += 1;
            continue;
        }
        let Some(&length) = tcp.options.get(index + 1) else {
            break;
        };
        let length = length as usize;
        if length < 2 || index + length > tcp.options.len() {
            break;
        }
        if kind == 8 {
            modified = true;
            index += length;
            continue;
        }
        kept.extend_from_slice(&tcp.options[index..index + length]);
        index += length;
    }
    if !modified {
        return false;
    }
    while !kept.len().is_multiple_of(4) {
        kept.push(0);
    }
    tcp.options = kept;
    tcp.data_offset = (5 + tcp.options.len() / 4) as u8;
    true
}

/// `setInitialTCPWindow`: force a 65535 window on the initial SYN.
pub fn set_initial_tcp_window(tcp: &mut TcpHeader) -> bool {
    let syn = tcp.flags & TcpHeader::SYN != 0;
    let ack = tcp.flags & TcpHeader::ACK != 0;
    if !syn || ack || tcp.window == 65535 {
        return false;
    }
    tcp.window = 65535;
    true
}

/// `zeroIPID`: clear the IPv4 identification field.
pub fn zero_ip_id(packet: &mut Packet) -> bool {
    if packet.is_ipv6 {
        return false;
    }
    let Some(ipv4) = packet.ipv4.as_mut() else {
        return false;
    };
    if ipv4.identification == 0 {
        return false;
    }
    ipv4.identification = 0;
    true
}

fn handle_packet(packet: &mut Packet, l3: &L3RewriteConfig) -> NfqVerdict {
    let mut modified = false;
    if l3.tcpts {
        modified |= clear_tcp_timestamp(&mut packet.tcp);
    }
    if l3.tcpwin {
        modified |= set_initial_tcp_window(&mut packet.tcp);
    }
    if l3.ipid {
        modified |= zero_ip_id(packet);
    }
    if !modified {
        return NfqVerdict::accept();
    }
    match packet.serialize() {
        Ok(payload) => NfqVerdict {
            payload: Some(payload),
            ct_mark: None,
            accept: true,
        },
        Err(error) => {
            log::error!("packet.Serialize error={error}");
            NfqVerdict::accept()
        }
    }
}

/// `ingressTTL`: forwarding decrements TTL after the ingress hook.
pub fn ingress_ttl(ttl: u8) -> u8 {
    if ttl == 255 {
        ttl
    } else {
        ttl + 1
    }
}

impl FirewallHooks for NetlinkServer {
    fn nft_setup(&self, fw: &Firewall, cfg: &Config) -> Result<(), NetfilterError> {
        let l3 = &cfg.l3_rewrite;
        let mut table = fw.table().clone();
        table.name = NFT_TABLE.to_string();
        let nft = Nft::new(fw.runner(), table.clone());
        let family = &table.family;
        let name = &table.name;
        let mut lines: Vec<String> = vec![format!("add table {family} {name}")];
        if l3.ttl {
            lines.push(format!(
                "add chain {family} {name} TTL {{ type filter hook postrouting priority mangle; }}"
            ));
            lines.push(format!(
                "add rule {family} {name} TTL mark {SO_INJECT_MARK} counter return"
            ));
            lines.push(format!(
                "add rule {family} {name} TTL ip ttl set {}",
                l3.ttl_value
            ));
        }
        if (l3.tcpts || l3.tcpwin) && !l3.ipid {
            lines.push(format!(
                "add chain {family} {name} HOOK_TCP_SYN {{ type filter hook postrouting priority mangle; }}"
            ));
            lines.push(format!(
                "add rule {family} {name} HOOK_TCP_SYN {IPT_RULE_IGNORE_PORTS_NFT}"
            ));
            lines.push(format!(
                "add rule {family} {name} HOOK_TCP_SYN tcp flags syn counter queue num {} bypass",
                self.nfq.queue_num()
            ));
        }
        if l3.ipid {
            lines.push(format!(
                "add chain {family} {name} HELPER_QUEUE {{ type filter hook postrouting priority mangle; }}"
            ));
            if l3.tcpwin || l3.tcpts {
                lines.push(format!(
                    "add rule {family} {name} HELPER_QUEUE tcp flags syn counter queue num {} bypass",
                    self.nfq.queue_num()
                ));
            }
            lines.push(format!(
                "add rule {family} {name} HELPER_QUEUE ip id != 0 meta l4proto tcp counter queue num {} bypass",
                self.nfq.queue_num()
            ));
        }
        if l3.block_quic {
            lines.push(format!(
                "add chain {family} {name} BLOCK_QUIC {{ type filter hook postrouting priority mangle; }}"
            ));
            lines.push(format!(
                "add rule {family} {name} BLOCK_QUIC meta l4proto udp udp dport 443 counter drop"
            ));
        }
        nft.run_script(&lines)?;
        if l3.ttl && ua3f_netfilter::flow_offload_enabled_with_runner(fw.runner().as_ref()) {
            // Go `nftSetup` applies the main transaction first, then installs
            // the ingress TTL chain separately and only logs a warning when
            // that second transaction fails.
            match ua3f_netfilter::get_lan_device_with_runner(fw.runner().as_ref()) {
                Ok(device) => {
                    let ingress = vec![
                        format!(
                            "add chain {family} {name} TTL_INGRESS {{ type filter hook ingress device \"{device}\" priority mangle; }}"
                        ),
                        format!(
                            "add rule {family} {name} TTL_INGRESS ip ttl set {}",
                            ingress_ttl(l3.ttl_value)
                        ),
                    ];
                    if let Err(error) = nft.run_script(&ingress) {
                        log::warn!("NftSetTTLIngress error={error}");
                    }
                }
                Err(error) => {
                    log::warn!("nftSetup netfilter.GetLanDevice error={error}");
                }
            }
        }
        Ok(())
    }

    fn nft_cleanup(&self, fw: &Firewall) -> Result<(), NetfilterError> {
        let mut table = fw.table().clone();
        table.name = NFT_TABLE.to_string();
        Nft::new(fw.runner(), table).delete_table()
    }

    fn ipt_setup(&self, fw: &Firewall, cfg: &Config) -> Result<(), NetfilterError> {
        let l3 = &cfg.l3_rewrite;
        let ipt = ua3f_netfilter::Iptables::new(fw.runner());
        if l3.ttl {
            ipt.append(
                TABLE,
                POSTROUTING,
                &[
                    "-m",
                    "mark",
                    "!",
                    "--mark",
                    &SO_INJECT_MARK.to_string(),
                    "-j",
                    "TTL",
                    "--ttl-set",
                    &l3.ttl_value.to_string(),
                ],
            )?;
            if ua3f_netfilter::flow_offload_enabled_with_runner(fw.runner().as_ref()) {
                self.nft_setup_ttl_ingress(fw, cfg)?;
            }
        }
        if (l3.tcpts || l3.tcpwin) && !l3.ipid {
            let rule = self.tcp_syn_queue_rule();
            let refs: Vec<&str> = rule.iter().map(|arg| arg.as_str()).collect();
            ipt.append(TABLE, POSTROUTING, &refs)?;
        }
        if l3.ipid {
            let rule = self.ip_queue_rule();
            let refs: Vec<&str> = rule.iter().map(|arg| arg.as_str()).collect();
            ipt.append(TABLE, POSTROUTING, &refs)?;
        }
        if l3.block_quic {
            ipt.append(
                TABLE,
                POSTROUTING,
                &["-p", "udp", "--dport", "443", "-j", "DROP"],
            )?;
        }
        Ok(())
    }

    fn ipt_cleanup(&self, fw: &Firewall) -> Result<(), NetfilterError> {
        let ipt = ua3f_netfilter::Iptables::new(fw.runner());
        let _ = ipt.delete(
            TABLE,
            POSTROUTING,
            &[
                "-m",
                "mark",
                "!",
                "--mark",
                &SO_INJECT_MARK.to_string(),
                "-j",
                "TTL",
                "--ttl-set",
                &self.cfg.l3_rewrite.ttl_value.to_string(),
            ],
        );
        let ip_rule = self.ip_queue_rule();
        let ip_refs: Vec<&str> = ip_rule.iter().map(|arg| arg.as_str()).collect();
        let _ = ipt.delete(TABLE, POSTROUTING, &ip_refs);
        let syn_rule = self.tcp_syn_queue_rule();
        let syn_refs: Vec<&str> = syn_rule.iter().map(|arg| arg.as_str()).collect();
        let _ = ipt.delete(TABLE, POSTROUTING, &syn_refs);
        let _ = ipt.delete(
            TABLE,
            POSTROUTING,
            &["-p", "udp", "--dport", "443", "-j", "DROP"],
        );
        if self.cfg.l3_rewrite.ttl {
            let _ = self.nft_cleanup(fw);
        }
        Ok(())
    }
}

impl NetlinkServer {
    /// Go `IptSetTTLIngress`/`NftSetTTLIngress`: on the iptables backend only the
    /// ingress TTL compensation chain is installed through nft, because the
    /// packet-modification/queue rules already exist as iptables rules.
    fn nft_setup_ttl_ingress(&self, fw: &Firewall, cfg: &Config) -> Result<(), NetfilterError> {
        let l3 = &cfg.l3_rewrite;
        let mut table = fw.table().clone();
        table.name = NFT_TABLE.to_string();
        let nft = Nft::new(fw.runner(), table.clone());
        let family = &table.family;
        let name = &table.name;
        // Go `IptSetTTLIngress` first adds the table, then resolves the LAN
        // device and returns its error (aborting helper startup) instead of
        // degrading silently.
        nft.run_script(&[format!("add table {family} {name}")])?;
        let device = ua3f_netfilter::get_lan_device_with_runner(fw.runner().as_ref())?;
        let lines: Vec<String> = vec![
            format!(
                "add chain {family} {name} TTL_INGRESS {{ type filter hook ingress device \"{device}\" priority mangle; }}"
            ),
            format!(
                "add rule {family} {name} TTL_INGRESS ip ttl set {}",
                ingress_ttl(l3.ttl_value)
            ),
        ];
        nft.run_script(&lines)
    }
}

/// nft rule for `NftRuleIgnorePorts` (the Go constant is reused by the helper
/// chains).
const IPT_RULE_IGNORE_PORTS_NFT: &str = "tcp dport { 22, 51080, 51090 } counter return";

impl NetlinkServer {
    fn tcp_syn_queue_rule(&self) -> Vec<String> {
        vec![
            "-p".to_string(),
            "tcp".to_string(),
            "--tcp-flags".to_string(),
            "SYN".to_string(),
            "SYN".to_string(),
            "-j".to_string(),
            "NFQUEUE".to_string(),
            "--queue-num".to_string(),
            self.nfq.queue_num().to_string(),
            "--queue-bypass".to_string(),
        ]
    }

    fn ip_queue_rule(&self) -> Vec<String> {
        vec![
            "-p".to_string(),
            "tcp".to_string(),
            "-j".to_string(),
            "NFQUEUE".to_string(),
            "--queue-num".to_string(),
            self.nfq.queue_num().to_string(),
            "--queue-bypass".to_string(),
        ]
    }
}

impl Server for NetlinkServer {
    fn start(&mut self) -> Result<(), ServerError> {
        let l3 = self.l3();
        let enabled = l3.ttl || l3.tcpts || l3.tcpwin || l3.ipid || l3.block_quic;
        if !enabled {
            return Ok(());
        }
        if l3.bpf_offload {
            // Go `Start`: the tc offload replaces the whole firewall/NFQUEUE
            // path and returns immediately after a successful attach.
            match Tc::new(&l3) {
                Ok(tc) => {
                    self.tc = Some(tc);
                    log::info!("BPF TC initialized successfully");
                    return Ok(());
                }
                Err(error) => {
                    log::error!(
                        "initialize BPF TC failed, please try disable BPF offload error={error}"
                    );
                    return Err(ServerError::Message(format!("tc.NewTC: {error}")));
                }
            }
        }
        self.firewall
            .setup(&self.cfg, self)
            .map_err(|error| ServerError::Message(error.to_string()))?;
        log::info!(
            "Packet modification configuration ttl={} ttl_value={} tcpts={} ipid={} tcp_init_window={} block_quic={}",
            l3.ttl,
            l3.ttl_value,
            l3.tcpts,
            l3.ipid,
            l3.tcpwin,
            l3.block_quic
        );
        if l3.tcpts || l3.tcpwin || l3.ipid {
            let l3 = l3.clone();
            let handler: PacketHandler =
                Arc::new(move |packet: &mut Packet| handle_packet(packet, &l3));
            self.nfq.set_handler(handler);
            self.nfq.start()?;
        }
        Ok(())
    }

    fn close(&mut self) -> Result<(), ServerError> {
        if let Some(mut tc) = self.tc.take() {
            tc.close();
        }
        let _ = self.firewall.cleanup(self);
        self.nfq.close();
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

impl Restartable for NetlinkServer {
    fn restart(&mut self, cfg: &Config) -> Result<Box<dyn Restartable>, ServerError> {
        // Go `Restart` closes first (firewall cleanup + queue unbind) so the
        // replacement can install its rules and bind its queue cleanly.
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

impl std::fmt::Debug for NetlinkServer {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("NetlinkServer")
            .field("queue_num", &self.nfq.queue_num())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ua3f_netfilter::{MockRunner, RunOutput};

    fn ok(stdout: &str) -> RunOutput {
        RunOutput {
            status: Some(0),
            stdout: stdout.to_string(),
            stderr: String::new(),
        }
    }

    fn failed(stderr: &str) -> RunOutput {
        RunOutput {
            status: Some(1),
            stdout: String::new(),
            stderr: stderr.to_string(),
        }
    }

    /// Runner with flow offload enabled, a valid LAN device and configurable
    /// failures for the ingress TTL transaction / ubus device lookup.
    fn scripted(ingress_fails: bool, lan_device_ok: bool) -> Arc<MockRunner> {
        Arc::new(
            MockRunner::new().with_responder(move |program, args, stdin| {
                let output = match program {
                    "nft" => match args.first().map(String::as_str) {
                        Some("list") => ok("flow add @0"),
                        Some("-f") => {
                            let script = stdin.unwrap_or_default();
                            if ingress_fails && script.contains("TTL_INGRESS") {
                                failed("ingress chain rejected")
                            } else {
                                ok("")
                            }
                        }
                        _ => ok(""),
                    },
                    "ubus" => match args.get(1).map(String::as_str) {
                        Some("network.interface.lan") => ok(r#"{"device":"br-lan"}"#),
                        Some("network.device") if lan_device_ok => {
                            ok(r#"{"br-lan":{"type":"bridge","bridge-members":["eth0"]}}"#)
                        }
                        _ => failed("Command failed: Not found"),
                    },
                    _ => ok(""),
                };
                Ok(output)
            }),
        )
    }

    fn nft_scripts(mock: &MockRunner) -> Vec<String> {
        mock.invocations()
            .into_iter()
            .filter_map(|invocation| invocation.stdin)
            .collect()
    }

    fn tcp_default() -> TcpHeader {
        TcpHeader {
            src_port: 0,
            dst_port: 0,
            seq: 0,
            ack: 0,
            data_offset: 5,
            ns: false,
            flags: 0,
            window: 0,
            checksum: 0,
            urgent: 0,
            options: Vec::new(),
        }
    }

    fn build() -> (NetlinkServer, Arc<MockRunner>) {
        let mock = Arc::new(MockRunner::new());
        let runner: Arc<dyn Runner> = mock.clone();
        let cfg = Config {
            l3_rewrite: L3RewriteConfig {
                ttl: true,
                ttl_value: 64,
                tcpts: true,
                ..Default::default()
            },
            ..Default::default()
        };
        let server =
            NetlinkServer::with_runner_and_backend(Arc::new(cfg), runner, Some(Backend::Ipt));
        (server, mock)
    }

    #[test]
    fn iptables_setup_installs_ttl_and_queue_rules() {
        let (server, mock) = build();
        let firewall = server.firewall().clone();
        firewall
            .setup(&server.base_config(), &server)
            .expect("setup");
        let lines = mock.command_lines();
        assert!(lines.contains(
            &"iptables -t mangle -A POSTROUTING -m mark ! --mark 3217 -j TTL --ttl-set 64 --wait"
                .to_string()
        ));
        assert!(lines.contains(&"iptables -t mangle -A POSTROUTING -p tcp --tcp-flags SYN SYN -j NFQUEUE --queue-num 10301 --queue-bypass --wait".to_string()));
    }

    #[test]
    fn clears_tcp_timestamp_and_pads_options() {
        let mut tcp = TcpHeader {
            options: vec![2, 4, 0x05, 0xb4, 8, 10, 0, 0, 0, 1, 0, 0, 0, 2, 1, 3, 3, 7],
            data_offset: 10,
            ..tcp_default()
        };
        assert!(clear_tcp_timestamp(&mut tcp));
        assert_eq!(tcp.options, vec![2, 4, 0x05, 0xb4, 3, 3, 7, 0]);
        assert_eq!(tcp.data_offset, 7);
    }

    #[test]
    fn sets_window_only_on_syn_without_ack() {
        let mut tcp = TcpHeader {
            flags: TcpHeader::SYN,
            window: 1024,
            ..tcp_default()
        };
        assert!(set_initial_tcp_window(&mut tcp));
        assert_eq!(tcp.window, 65535);
        assert!(!set_initial_tcp_window(&mut tcp));
        let mut tcp = TcpHeader {
            flags: TcpHeader::SYN | TcpHeader::ACK,
            window: 1024,
            ..tcp_default()
        };
        assert!(!set_initial_tcp_window(&mut tcp));
    }

    #[test]
    fn ingress_ttl_saturates() {
        assert_eq!(ingress_ttl(64), 65);
        assert_eq!(ingress_ttl(255), 255);
    }

    #[test]
    fn nft_syn_hook_ignores_destination_ports() {
        let mock = Arc::new(MockRunner::new());
        let runner: Arc<dyn Runner> = mock.clone();
        let mut cfg = Config::default();
        cfg.l3_rewrite.ttl = true;
        cfg.l3_rewrite.tcpts = true;
        let server =
            NetlinkServer::with_runner_and_backend(Arc::new(cfg), runner, Some(Backend::Nft));
        server
            .firewall()
            .setup(&server.base_config(), &server)
            .expect("setup");
        let scripts: Vec<String> = mock
            .invocations()
            .into_iter()
            .filter_map(|invocation| invocation.stdin)
            .collect();
        assert!(
            scripts
                .iter()
                .any(|script| script.contains("tcp dport { 22, 51080, 51090 } counter return")),
            "scripts={scripts:?}"
        );
    }

    #[test]
    fn nft_setup_commits_core_rules_when_ingress_ttl_fails() {
        let mock = scripted(true, true);
        let mut cfg = Config::default();
        cfg.l3_rewrite.ttl = true;
        cfg.l3_rewrite.ttl_value = 64;
        let server =
            NetlinkServer::with_runner_and_backend(Arc::new(cfg), mock.clone(), Some(Backend::Nft));
        server
            .firewall()
            .setup(&server.base_config(), &server)
            .expect("core transaction must succeed even if ingress TTL fails");
        let scripts = nft_scripts(&mock);
        let main = scripts
            .iter()
            .position(|script| script.contains("add chain inet UA3F_HELPER TTL {"))
            .expect("main TTL chain");
        let ingress = scripts
            .iter()
            .position(|script| script.contains("TTL_INGRESS"))
            .expect("ingress chain");
        assert!(
            main < ingress,
            "main transaction must be applied before ingress: {scripts:?}"
        );
    }

    #[test]
    fn nft_setup_skips_ingress_ttl_when_lan_device_lookup_fails() {
        let mock = scripted(false, false);
        let mut cfg = Config::default();
        cfg.l3_rewrite.ttl = true;
        let server =
            NetlinkServer::with_runner_and_backend(Arc::new(cfg), mock.clone(), Some(Backend::Nft));
        server
            .firewall()
            .setup(&server.base_config(), &server)
            .expect("LAN lookup failure must only warn on nft");
        let scripts = nft_scripts(&mock);
        assert!(
            scripts
                .iter()
                .any(|script| script.contains("add table inet UA3F_HELPER")),
            "core table must still be installed: {scripts:?}"
        );
        assert!(
            !scripts.iter().any(|script| script.contains("TTL_INGRESS")),
            "ingress chain must be skipped: {scripts:?}"
        );
    }

    #[test]
    fn iptables_setup_aborts_when_lan_device_lookup_fails() {
        let mock = scripted(false, false);
        let mut cfg = Config::default();
        cfg.l3_rewrite.ttl = true;
        let server =
            NetlinkServer::with_runner_and_backend(Arc::new(cfg), mock.clone(), Some(Backend::Ipt));
        let error = server
            .firewall()
            .setup(&server.base_config(), &server)
            .expect_err("Go IptSetTTLIngress returns the GetLanDevice error");
        assert!(error.to_string().contains("ubus"), "error={error}");
        let scripts = nft_scripts(&mock);
        assert!(
            scripts
                .iter()
                .any(|script| script.contains("add table inet UA3F_HELPER")),
            "Go adds the nft table before resolving the device: {scripts:?}"
        );
    }

    #[test]
    fn iptables_setup_installs_ingress_ttl_after_lan_lookup() {
        let mock = scripted(false, true);
        let mut cfg = Config::default();
        cfg.l3_rewrite.ttl = true;
        let server =
            NetlinkServer::with_runner_and_backend(Arc::new(cfg), mock.clone(), Some(Backend::Ipt));
        server
            .firewall()
            .setup(&server.base_config(), &server)
            .expect("setup");
        let scripts = nft_scripts(&mock);
        assert!(
            scripts
                .iter()
                .any(|script| script.contains("TTL_INGRESS") && script.contains("\"eth0\"")),
            "ingress chain must target the first bridge member: {scripts:?}"
        );
    }
}
