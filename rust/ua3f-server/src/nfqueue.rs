//! Port of `internal/server/nfqueue`: packet rewriting through NFQUEUE.
//!
//! Instead of a userspace TCP proxy, packets in established connections are
//! queued to this process; the rewriter edits the payload (User-Agent) and the
//! verdict carries the altered packet plus a conntrack mark that drives the
//! sniffing state machine.

use std::net::IpAddr;
use std::sync::Arc;

use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use ua3f_core::common::{Packet, Rewriter, Server, ServerError};
use ua3f_core::config::{Config, RewriteMode};
use ua3f_core::statistics::Recorder;
use ua3f_netfilter::{
    Backend, Firewall, FirewallHooks, NetfilterError, Nft, Runner, SystemRunner,
    IPT_RULE_IGNORE_IP, IPT_RULE_IGNORE_LAN, IPT_RULE_IGNORE_PORTS, IPT_RULE_IGNORE_REPLY, LANSET,
    SKIP_IPSET,
};
use ua3f_rewrite::rewrite::new_rewriter;

use crate::base::{BaseServer, SO_INJECT_MARK};
use crate::nfq::{NfqVerdict, NfqueueServer as NfqServer, PacketHandler};

const TABLE: &str = "mangle";
const CHAIN: &str = "UA3F";
const JUMP_POINT: &str = "POSTROUTING";
const QUEUE_NUM: u16 = 10201;

/// Marks used by the packet rewriting state machine.
#[derive(Debug, Clone, Copy)]
pub struct Marks {
    pub sniff_lower: u32,
    pub sniff_upper: u32,
    pub http: u32,
    pub not_http: u32,
}

impl Default for Marks {
    fn default() -> Self {
        Self {
            sniff_lower: 10201,
            sniff_upper: 10216,
            http: 202,
            not_http: 201,
        }
    }
}

/// `nfqueue.Server`.
pub struct NfqueueServer {
    base: BaseServer,
    firewall: Arc<Firewall>,
    nfq: NfqServer,
    marks: Marks,
    watch_task: Option<JoinHandle<()>>,
    skip_ip_rx: Option<mpsc::Receiver<IpAddr>>,
}

impl NfqueueServer {
    pub fn new(cfg: Arc<Config>, rewriter: Arc<dyn Rewriter>, recorder: Arc<Recorder>) -> Self {
        Self::with_runner(cfg, rewriter, recorder, Arc::new(SystemRunner))
    }

    pub fn with_runner(
        cfg: Arc<Config>,
        rewriter: Arc<dyn Rewriter>,
        recorder: Arc<Recorder>,
        runner: Arc<dyn Runner>,
    ) -> Self {
        Self::with_runner_and_backend(cfg, rewriter, recorder, runner, None)
    }

    pub fn with_runner_and_backend(
        cfg: Arc<Config>,
        rewriter: Arc<dyn Rewriter>,
        recorder: Arc<Recorder>,
        runner: Arc<dyn Runner>,
        backend: Option<Backend>,
    ) -> Self {
        let (skip_ip_tx, skip_ip_rx) = mpsc::channel(512);
        let mut base = BaseServer::new(cfg, rewriter, recorder, None);
        base.skip_ip_tx = Some(skip_ip_tx);
        let firewall = match backend {
            Some(backend) => Firewall::with_backend(runner, backend),
            None => Firewall::new(runner),
        };
        Self {
            base,
            firewall: Arc::new(firewall),
            nfq: NfqServer::new(QUEUE_NUM),
            marks: Marks::default(),
            watch_task: None,
            skip_ip_rx: Some(skip_ip_rx),
        }
    }

    pub fn firewall(&self) -> &Arc<Firewall> {
        &self.firewall
    }

    pub fn base_config(&self) -> Arc<Config> {
        self.base.cfg.clone()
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
                    _ = ticker.tick() => { let _ = firewall.add_skip_domains(); }
                    ip = skip_ip_rx.recv() => {
                        match ip {
                            Some(ip) => { let _ = firewall.add_skip_ip(ip); }
                            None => break,
                        }
                    }
                }
            }
        }));
    }

    fn start_inner(&mut self) -> Result<(), ServerError> {
        self.firewall
            .setup(&self.base.cfg, self)
            .map_err(|error| ServerError::Message(error.to_string()))?;
        self.base.recorder.start();
        let base = self.base.clone();
        let marks = self.marks;
        let handler: PacketHandler =
            Arc::new(move |packet: &mut Packet| handle_packet(&base, &marks, packet));
        self.nfq.set_handler(handler);
        self.nfq.start()?;
        self.start_watch();
        Ok(())
    }
}

fn handle_packet(base: &BaseServer, marks: &Marks, packet: &mut Packet) -> NfqVerdict {
    // Go's `packet.TCP == nil` guard never fires after a successful NewPacket
    // (the TCP layer is pre-allocated); non-TCP packets arrive with a zero TCP
    // layer/empty payload and fall through to the normal mark/cache handling.
    // `nfq.rs` accepts malformed packets that `Packet::new` rejects.
    if base.cfg.rewrite_mode == RewriteMode::Direct {
        return NfqVerdict::accept();
    }
    if base.cache.contains_key(&packet.dst_addr) {
        log::debug!(
            "Destination in cache, direct forward src={} dst={}",
            packet.src_addr,
            packet.dst_addr
        );
        // Go still runs the cache-hit verdict through `getNextMark` with
        // `NeedCache: true`; it does not jump straight to the NotHTTP mark.
        let result = ua3f_core::common::RewriteDecision {
            need_cache: true,
            ..Default::default()
        };
        let (set_mark, next_mark) = next_mark(packet, &result, marks, base);
        return NfqVerdict {
            payload: None,
            ct_mark: set_mark.then_some(next_mark),
            accept: true,
        };
    }
    let mut metadata = ua3f_core::common::Metadata::new();
    metadata.packet = Some(Box::new(packet.clone()));
    let result = base.rewriter.rewrite_request(&mut metadata);
    if result.need_skip {
        if let Some(tx) = &base.skip_ip_tx {
            let _ = tx.try_send(packet.dst_ip);
        }
    }
    let payload = if result.modified {
        // Go accepts the original packet and writes no conntrack mark when
        // serialization fails; computing the mark here would poison the
        // sniff state machine.
        let serialized = metadata
            .packet
            .as_ref()
            .map(|modified| modified.serialize());
        match serialized {
            Some(Ok(bytes)) => Some(bytes),
            Some(Err(error)) => {
                log::error!(
                    "serializeIPPacket error={error} src={} dst={}",
                    packet.src_addr,
                    packet.dst_addr
                );
                return NfqVerdict::accept();
            }
            None => {
                log::error!(
                    "serializeIPPacket error=rewriter removed the packet src={} dst={}",
                    packet.src_addr,
                    packet.dst_addr
                );
                return NfqVerdict::accept();
            }
        }
    } else {
        None
    };
    let (set_mark, next_mark) = next_mark(packet, &result, marks, base);
    NfqVerdict {
        payload,
        ct_mark: set_mark.then_some(next_mark),
        accept: true,
    }
}

/// `getNextMark`: decide the conntrack mark that drives the sniffing state.
fn next_mark(
    packet: &Packet,
    result: &ua3f_core::common::RewriteDecision,
    marks: &Marks,
    base: &BaseServer,
) -> (bool, u32) {
    if result.need_skip {
        return (true, marks.not_http);
    }
    let Some(mark) = packet.get_ct_mark() else {
        return (true, marks.sniff_lower);
    };
    log::debug!(
        "Current connmark: {} src={} dst={}",
        mark,
        packet.src_addr,
        packet.dst_addr
    );
    if mark == marks.not_http || mark == marks.http {
        return (false, 0);
    }
    if result.need_cache {
        return (true, marks.not_http);
    }
    if result.modified {
        return (true, marks.http);
    }
    if mark == 0 {
        return (true, marks.sniff_lower);
    }
    if mark == marks.sniff_upper {
        log::debug!(
            "Connmark reached upper limit, marking as NotHTTP src={} dst={}",
            packet.src_addr,
            packet.dst_addr
        );
        base.cache.insert(packet.dst_addr.clone(), ());
        return (true, marks.not_http);
    }
    if mark >= marks.sniff_lower && mark < marks.sniff_upper {
        return (true, mark + 1);
    }
    (false, 0)
}

impl FirewallHooks for NfqueueServer {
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
            "add chain {} {} POSTROUTING {{ type filter hook postrouting priority mangle - 20; }}",
            table.family, table.name
        ));
        let mut rules: Vec<String> = vec![
            ua3f_netfilter::nft_rule_ignore_not_tcp(),
            ua3f_netfilter::nft_rule_ignore_reply(),
            ua3f_netfilter::nft_rule_ignore_lan(),
            ua3f_netfilter::nft_rule_ignore_lan6(),
            ua3f_netfilter::nft_rule_ignore_ip(),
            ua3f_netfilter::nft_rule_ignore_ip6(),
            ua3f_netfilter::nft_rule_ignore_ports(),
            format!("mark {SO_INJECT_MARK} counter return"),
            format!("ct mark {} counter return", self.marks.not_http),
        ];
        let ih_available = nft.ih_available();
        if ih_available {
            rules.push(format!(
                "meta l4proto tcp ct direction original ct state established @ih,0,8 & 0 == 0 counter queue num {} bypass",
                self.nfq.queue_num()
            ));
        } else {
            rules.push(format!(
                "meta l4proto tcp ct direction original ct state established ip length > 40 counter queue num {} bypass",
                self.nfq.queue_num()
            ));
        }
        for rule in rules {
            lines.push(format!(
                "add rule {} {} POSTROUTING {}",
                table.family, table.name, rule
            ));
        }
        nft.run_script(&lines)
    }

    fn nft_cleanup(&self, fw: &Firewall) -> Result<(), NetfilterError> {
        Nft::new(fw.runner(), fw.table().clone()).delete_table()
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
        let position = detect_nfqueue_position(fw);
        match position {
            Some(position) => {
                ipt.insert(TABLE, JUMP_POINT, position, &["-p", "tcp", "-j", CHAIN])?
            }
            None => ipt.append(TABLE, JUMP_POINT, &["-p", "tcp", "-j", CHAIN])?,
        }
        ipt.append(TABLE, CHAIN, IPT_RULE_IGNORE_REPLY)?;
        ipt.append(TABLE, CHAIN, IPT_RULE_IGNORE_LAN)?;
        ipt.append(TABLE, CHAIN, IPT_RULE_IGNORE_IP)?;
        ipt.append(TABLE, CHAIN, IPT_RULE_IGNORE_PORTS)?;
        let inject = SO_INJECT_MARK.to_string();
        ipt.append(
            TABLE,
            CHAIN,
            &["-m", "mark", "--mark", &inject, "-j", "RETURN"],
        )?;
        let not_http = self.marks.not_http.to_string();
        ipt.append(
            TABLE,
            CHAIN,
            &["-m", "connmark", "--mark", &not_http, "-j", "RETURN"],
        )?;
        let queue = self.nfq.queue_num().to_string();
        ipt.append(
            TABLE,
            CHAIN,
            &[
                "-m",
                "conntrack",
                "--ctdir",
                "ORIGINAL",
                "--ctstate",
                "ESTABLISHED",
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

/// Find the position where the UA3F chain must be inserted so that it runs
/// before the existing NFQUEUE/DESYNC rules (`detectNfqueue`).
fn detect_nfqueue_position(fw: &Firewall) -> Option<i32> {
    let args = [
        "-t".to_string(),
        TABLE.to_string(),
        "-S".to_string(),
        JUMP_POINT.to_string(),
    ];
    let output = fw.runner().run("iptables", &args).ok()?;
    if !output.success() {
        return None;
    }
    // `iptables -S` starts with the `-P` policy line at 0-based index 0, so
    // the 0-based index of a rule equals its 1-based `-I` position. Go returns
    // `lastIndex+1` and calls `Insert(pos-1)`, i.e. inserts the UA3F chain
    // immediately before the last NFQUEUE/DESYNC rule so the rewriter runs
    // ahead of the helper/desync rules.
    let mut last = None;
    for (index, line) in output.stdout.lines().enumerate() {
        if line.contains("NFQUEUE") || line.contains("DESYNC") {
            last = Some(index as i32);
        }
    }
    last
}

impl Server for NfqueueServer {
    fn start(&mut self) -> Result<(), ServerError> {
        if let Err(error) = self.start_inner() {
            // The firewall was installed before the queue could be opened;
            // roll it back so a failed start never leaves rules behind.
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
        self.nfq.close();
        Ok(())
    }

    fn restart(&mut self, cfg: &Config) -> Result<Box<dyn Server>, ServerError> {
        // Go closes the old server first so its firewall cleanup and queue
        // unbind happen before the replacement binds the same queue number.
        Server::close(self)?;
        let new_rewriter = new_rewriter(cfg, Some(self.base.recorder.clone()))
            .map_err(|error| ServerError::Message(error.to_string()))?;
        let mut new_server = Self::with_runner(
            Arc::new(cfg.clone()),
            new_rewriter,
            self.base.recorder.clone(),
            self.firewall.runner().clone(),
        );
        new_server.start()?;
        Ok(Box::new(new_server))
    }

    fn rewriter(&self) -> Option<Arc<dyn Rewriter>> {
        Some(self.base.rewriter.clone())
    }
}

impl std::fmt::Debug for NfqueueServer {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("NfqueueServer")
            .field("queue_num", &self.nfq.queue_num())
            .field("marks", &self.marks)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ua3f_netfilter::{MockRunner, RunOutput};

    fn responder(
        listing: &'static str,
    ) -> impl Fn(&str, &[String], Option<&str>) -> std::io::Result<RunOutput> + Send + Sync + 'static
    {
        move |program, args, _| {
            let stdout = if program == "ipset" && args.len() == 1 && args[0] == "--version" {
                "ipset v7.15, protocol version: 7".to_string()
            } else if program == "iptables"
                && args.len() == 4
                && args[0] == "-t"
                && args[1] == TABLE
                && args[2] == "-S"
                && args[3] == JUMP_POINT
            {
                listing.to_string()
            } else {
                String::new()
            };
            Ok(RunOutput {
                status: Some(0),
                stdout,
                stderr: String::new(),
            })
        }
    }

    fn build() -> (NfqueueServer, Arc<MockRunner>) {
        let mock = Arc::new(MockRunner::new().with_responder(responder("")));
        let runner: Arc<dyn Runner> = mock.clone();
        let cfg = Config {
            port: 1127,
            ..Default::default()
        };
        let recorder = Arc::new(Recorder::new());
        let rewriter = new_rewriter(&cfg, Some(recorder.clone())).expect("rewriter");
        let server = NfqueueServer::with_runner_and_backend(
            Arc::new(cfg),
            rewriter,
            recorder,
            runner,
            Some(Backend::Ipt),
        );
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
    fn iptables_setup_queues_established_traffic() {
        let (server, mock) = build();
        let firewall = server.firewall().clone();
        firewall
            .setup(&server.base_config(), &server)
            .expect("setup");
        let lines = mock.command_lines();
        assert!(has_command(&lines, "iptables -t mangle -N UA3F"));
        assert!(has_command(
            &lines,
            "iptables -t mangle -A POSTROUTING -p tcp -j UA3F"
        ));
        assert!(has_command(
            &lines,
            "iptables -t mangle -A UA3F -m conntrack --ctdir ORIGINAL --ctstate ESTABLISHED -m length --length 41:0xffff -j NFQUEUE --queue-num 10201 --queue-bypass"
        ));
    }

    #[test]
    fn jump_is_inserted_before_existing_helper_rules() {
        let mock = Arc::new(MockRunner::new().with_responder(responder(
            "-P POSTROUTING ACCEPT\n-A POSTROUTING -p tcp -j NFQUEUE --queue-num 10301 --queue-bypass\n",
        )));
        let runner: Arc<dyn Runner> = mock.clone();
        let cfg = Config {
            port: 1127,
            ..Default::default()
        };
        let recorder = Arc::new(Recorder::new());
        let rewriter = new_rewriter(&cfg, Some(recorder.clone())).expect("rewriter");
        let server = NfqueueServer::with_runner_and_backend(
            Arc::new(cfg),
            rewriter,
            recorder,
            runner,
            Some(Backend::Ipt),
        );
        server
            .firewall()
            .setup(&server.base_config(), &server)
            .expect("setup");
        let lines = mock.command_lines();
        assert!(
            has_command(&lines, "iptables -t mangle -I POSTROUTING 1 -p tcp -j UA3F"),
            "lines={lines:?}"
        );
    }

    #[test]
    fn direct_mode_accepts_packets_unchanged() {
        let (mut server, _mock) = build();
        server.base.cfg = Arc::new(Config {
            rewrite_mode: RewriteMode::Direct,
            ..(*server.base.cfg).clone()
        });
        let mut payload = vec![0u8; 40];
        payload[0] = 0x45;
        payload[2..4].copy_from_slice(&40u16.to_be_bytes());
        payload[9] = 6;
        payload[32] = 0x50; // TCP data offset 5
        let mut packet = Packet::new(ua3f_core::common::NfAttribute::new(payload)).expect("packet");
        let verdict = handle_packet(&server.base, &server.marks, &mut packet);
        assert!(verdict.accept);
        assert!(verdict.payload.is_none());
        assert!(verdict.ct_mark.is_none());
    }

    fn ct_attr(ty: u32, value: u32) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&8u16.to_ne_bytes());
        out.extend_from_slice(&(ty as u16).to_ne_bytes());
        out.extend_from_slice(&value.to_be_bytes());
        out
    }

    fn tcp_packet(mark: Option<u32>) -> Packet {
        let mut payload = vec![0u8; 40];
        payload[0] = 0x45;
        payload[2..4].copy_from_slice(&40u16.to_be_bytes());
        payload[8] = 64;
        payload[9] = 6;
        payload[12..16].copy_from_slice(&[10, 0, 0, 1]);
        payload[16..20].copy_from_slice(&[10, 0, 0, 2]);
        payload[20..22].copy_from_slice(&1234u16.to_be_bytes());
        payload[22..24].copy_from_slice(&80u16.to_be_bytes());
        payload[32] = 0x50; // TCP data offset 5
        let ct = mark.map(|mark| ct_attr(8, mark));
        Packet::new(ua3f_core::common::NfAttribute {
            payload,
            ct,
            packet_id: 1,
        })
        .expect("packet")
    }

    /// Exercise the cache-hit path and return the verdict's conntrack mark.
    fn cache_hit_mark(mark: Option<u32>) -> Option<u32> {
        let (server, _mock) = build();
        let mut packet = tcp_packet(mark);
        server.base.cache.insert(packet.dst_addr.clone(), ());
        let verdict = handle_packet(&server.base, &server.marks, &mut packet);
        assert!(verdict.accept);
        assert!(verdict.payload.is_none());
        verdict.ct_mark
    }

    #[test]
    fn cache_hit_without_a_mark_uses_the_sniff_mark() {
        assert_eq!(cache_hit_mark(None), Some(10201));
    }

    #[test]
    fn cache_hit_preserves_http_and_not_http_marks() {
        assert_eq!(cache_hit_mark(Some(201)), None);
        assert_eq!(cache_hit_mark(Some(202)), None);
    }

    #[test]
    fn cache_hit_other_mark_becomes_not_http() {
        assert_eq!(cache_hit_mark(Some(5000)), Some(201));
    }

    /// Rewriter that claims a modification but leaves a packet that cannot be
    /// serialized (no IPv4 or IPv6 header).
    struct BrokenSerializationRewriter;

    impl ua3f_core::common::Rewriter for BrokenSerializationRewriter {
        fn rewrite_request(
            &self,
            metadata: &mut ua3f_core::common::Metadata,
        ) -> ua3f_core::common::RewriteDecision {
            if let Some(packet) = metadata.packet.as_mut() {
                packet.ipv4 = None;
                packet.ipv6 = None;
            }
            ua3f_core::common::RewriteDecision {
                modified: true,
                ..Default::default()
            }
        }

        fn rewrite_response(
            &self,
            _metadata: &mut ua3f_core::common::Metadata,
        ) -> ua3f_core::common::RewriteDecision {
            ua3f_core::common::RewriteDecision::default()
        }

        fn serve_request(&self) -> bool {
            false
        }

        fn serve_response(&self) -> bool {
            false
        }

        fn header_rules(&self) -> Vec<Arc<dyn ua3f_core::common::Rule>> {
            Vec::new()
        }

        fn body_rules(&self) -> Vec<Arc<dyn ua3f_core::common::Rule>> {
            Vec::new()
        }

        fn redirect_rules(&self) -> Vec<Arc<dyn ua3f_core::common::Rule>> {
            Vec::new()
        }
    }

    #[test]
    fn serialization_failure_accepts_without_writing_a_mark() {
        let (mut server, _mock) = build();
        server.base.rewriter = Arc::new(BrokenSerializationRewriter);
        // Even an existing sniff mark would have advanced to 202 on success.
        let mut packet = tcp_packet(Some(10201));
        let verdict = handle_packet(&server.base, &server.marks, &mut packet);
        assert!(verdict.accept);
        assert!(verdict.payload.is_none());
        assert_eq!(verdict.ct_mark, None);
    }

    #[test]
    fn start_failure_cleans_up_the_firewall() {
        let (mut server, mock) = build();
        server
            .nfq
            .set_test_queue_failure(crate::nfq::TestQueueFailure::Conntrack);
        assert!(server.start().is_err());
        let lines = mock.command_lines();
        let cleanup_count = lines
            .iter()
            .filter(|line| line.contains("iptables -t mangle -D POSTROUTING -p tcp -j UA3F"))
            .count();
        assert!(
            cleanup_count >= 2,
            "cleanup must run at setup and after the failed start: {lines:?}"
        );
    }
}
