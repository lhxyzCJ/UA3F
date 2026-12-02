//! Firewall setup shared by the transparent proxy modes.
//!
//! Port of `internal/netfilter/firewall.go`, `iptables.go` and `nftables.go`.
//! Backend detection mirrors the Go implementation: nftables is preferred when
//! the binary exists (and, on OpenWrt, the tproxy/nfqueue kmods are installed);
//! otherwise iptables+ipset is used. Commands are generated here and executed
//! through a [`Runner`], which keeps the rules testable without root.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::sync::{Arc, Mutex, OnceLock};

use ua3f_core::config::{Config, ServerMode};
use ua3f_core::daemon;

use crate::iptables::Iptables;
use crate::nftables::Nft;
use crate::runner::{RunOutput, Runner};

pub const NFT: &str = "nft";
pub const IPT: &str = "ipt";

pub const LANSET: &str = "UA3F_LAN";
pub const SKIP_IPSET: &str = "UA3F_SKIP_IPSET";
pub const SKIP_PORTS: &str = "22,51080,51090";
pub const FAKEIP_RANGE: &str = "198.18.0.0/16,198.18.0.1/15,28.0.0.1/8";
pub const HELPER_QUEUE: u16 = 10301;
pub const DESYNC_REORDER_QUEUE: u16 = 10901;
pub const DESYNC_INJECT_QUEUE: u16 = 10902;

pub const OC: &str = "openclash";
pub const SC: &str = "shellcrash";

pub const LAN_CIDRS: &[&str] = &[
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "224.0.0.0/4",
    "240.0.0.0/4",
];

pub const LAN6_CIDRS: &[&str] = &[
    "::/128",
    "::1/128",
    "::ffff:0:0/96",
    "64:ff9b::/96",
    "2001:db8::/32",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
];

pub const SKIP_DOMAINS: &[&str] = &[
    "st.dl.eccdnx.com",
    "st.dl.bscstorage.net",
    "st.dl.pinyuncloud.com",
    "dl.steam.clngaa.com",
    "cdn-ws.content.steamchina.com",
    "cdn-qc.content.steamchina.com",
    "cdn-ali.content.steamchina.com",
    "xz.pphimalayanrt.com",
    "lv.queniujq.cn",
    "alibaba.cdn.steampipe.steamcontent.com",
];

/// Errors raised while preparing the firewall.
#[derive(Debug, thiserror::Error)]
pub enum NetfilterError {
    #[error("command failed: {program} {args:?}: {stderr}")]
    Command {
        program: String,
        args: Vec<String>,
        stderr: String,
    },
    #[error("io error: {0}")]
    Io(#[from] io::Error),
    #[error("unsupported or no firewall backend: {0}")]
    NoBackend(String),
    #[error("nftables setup function is nil")]
    NftSetupMissing,
    #[error("iptables setup function is nil")]
    IptSetupMissing,
    #[error("no route found for wan interface")]
    NoWanRoute,
    #[error("no device found for lan interface")]
    NoLanDevice,
    #[error("device {0} not found")]
    DeviceNotFound(String),
    #[error("bridge {0} has no members")]
    EmptyBridge(String),
    #[error("parse error: {0}")]
    Parse(String),
}

/// Which firewall backend is in use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backend {
    Nft,
    Ipt,
}

impl Backend {
    pub fn as_str(self) -> &'static str {
        match self {
            Backend::Nft => NFT,
            Backend::Ipt => IPT,
        }
    }
}

/// nftables table used by every mode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NftTable {
    pub name: String,
    pub family: String,
}

impl Default for NftTable {
    fn default() -> Self {
        Self {
            name: "UA3F".to_string(),
            family: "inet".to_string(),
        }
    }
}

/// Mode-specific firewall callbacks (the Go `Firewall` function fields).
pub trait FirewallHooks {
    fn nft_setup(&self, fw: &Firewall, cfg: &Config) -> Result<(), NetfilterError>;
    fn nft_cleanup(&self, fw: &Firewall) -> Result<(), NetfilterError>;
    fn ipt_setup(&self, fw: &Firewall, cfg: &Config) -> Result<(), NetfilterError>;
    fn ipt_cleanup(&self, fw: &Firewall) -> Result<(), NetfilterError>;
}

/// Shared firewall handle: backend detection plus rule helpers.
pub struct Firewall {
    runner: Arc<dyn Runner>,
    backend: Mutex<Option<Backend>>,
    table: NftTable,
}

impl Firewall {
    pub fn new(runner: Arc<dyn Runner>) -> Self {
        Self {
            runner,
            backend: Mutex::new(None),
            table: NftTable::default(),
        }
    }

    /// Build a firewall with a fixed backend (tests / explicit configuration).
    pub fn with_backend(runner: Arc<dyn Runner>, backend: Backend) -> Self {
        Self {
            runner,
            backend: Mutex::new(Some(backend)),
            table: NftTable::default(),
        }
    }

    pub fn runner(&self) -> &Arc<dyn Runner> {
        &self.runner
    }

    pub fn table(&self) -> &NftTable {
        &self.table
    }

    pub fn backend(&self) -> Option<Backend> {
        *self.backend.lock().expect("backend")
    }

    /// nftables helper bound to this firewall's table.
    pub fn nft(&self) -> Nft<'_> {
        Nft::new(&self.runner, self.table.clone())
    }

    /// Run `program` and turn a non-zero exit into an error.
    pub fn run(&self, program: &str, args: &[&str]) -> Result<RunOutput, NetfilterError> {
        let owned: Vec<String> = args.iter().map(|arg| (*arg).to_string()).collect();
        let output = self.runner.run(program, &owned)?;
        if !output.success() {
            return Err(NetfilterError::Command {
                program: program.to_string(),
                args: owned,
                stderr: output.stderr.clone(),
            });
        }
        Ok(output)
    }

    /// Detect the backend, run the mode setup callbacks and return the backend.
    pub fn setup(
        &self,
        cfg: &Config,
        hooks: &dyn FirewallHooks,
    ) -> Result<Backend, NetfilterError> {
        let _ = self.cleanup(hooks);
        let backend = match self.backend() {
            Some(backend) => backend,
            None => detect_backend(cfg)?,
        };
        *self.backend.lock().expect("backend") = Some(backend);
        log::info!("Setup firewall backend={}", backend.as_str());
        log::debug!("Exempt LAN CIDRs {:?}", lan_cidrs());
        let result = match backend {
            Backend::Nft => hooks.nft_setup(self, cfg),
            Backend::Ipt => hooks.ipt_setup(self, cfg),
        };
        if let Err(error) = &result {
            let _ = self.cleanup(hooks);
            log::error!("firewall setup failed error={error}");
        }
        self.dump_nftables();
        self.dump_iptables();
        result?;
        Ok(backend)
    }

    /// Run both cleanup callbacks (the Go implementation always tries both).
    pub fn cleanup(&self, hooks: &dyn FirewallHooks) -> Result<(), NetfilterError> {
        if let Err(error) = hooks.nft_cleanup(self) {
            log::debug!("nftables cleanup error={error}");
        }
        if let Err(error) = hooks.ipt_cleanup(self) {
            log::debug!("iptables cleanup error={error}");
        }
        Ok(())
    }

    pub fn dump_nftables(&self) {
        if let Ok(output) = self.runner.run(
            "nft",
            &[
                "--handle".to_string(),
                "list".to_string(),
                "ruleset".to_string(),
            ],
        ) {
            if output.success() {
                log::debug!("nftables ruleset:\n{}", output.stdout);
            }
        }
    }

    pub fn dump_iptables(&self) {
        for table in ["filter", "nat", "mangle", "raw"] {
            let args: Vec<String> = ["-t", table, "-L", "-v", "-n", "--line-numbers"]
                .iter()
                .map(|arg| (*arg).to_string())
                .collect();
            if let Ok(output) = self.runner.run("iptables", &args) {
                if output.success() {
                    log::debug!("iptables table({table}):\n{}", output.stdout);
                }
            }
        }
    }

    /// Add one IP to the skip set (nftables element or ipset entry).
    pub fn add_skip_ip(&self, ip: IpAddr) -> Result<(), NetfilterError> {
        match self.backend() {
            Some(Backend::Nft) => self.nft().add_skip_ips(&[ip.to_string()], ip.is_ipv6()),
            Some(Backend::Ipt) => {
                // Go `IptAddSkipIP` constructs the set with `Exist(true)` on
                // every call, so a missing/destroyed set is recreated with
                // `-exist` before the add (internal/netfilter/iptables.go).
                let ipt = Iptables::new(&self.runner);
                ipt.ipset_create(SKIP_IPSET, "hash:ip", "inet", Some(3600), true)?;
                ipt.ipset_add(SKIP_IPSET, &ip.to_string(), true)
            }
            None => Err(NetfilterError::NoBackend("none".to_string())),
        }
    }

    /// Resolve the static skip domains and add them to the skip set.
    pub fn add_skip_domains(&self) -> Result<(), NetfilterError> {
        let (v4, v6) = resolve_domains(SKIP_DOMAINS);
        self.add_skip_domains_resolved(&v4, &v6)
    }

    /// Add already-resolved skip addresses (split out so the add/error policy
    /// can be tested without real DNS).
    fn add_skip_domains_resolved(
        &self,
        v4: &[String],
        v6: &[String],
    ) -> Result<(), NetfilterError> {
        match self.backend() {
            Some(Backend::Nft) => {
                if !v4.is_empty() {
                    if let Err(error) = self.nft().add_skip_ips(v4, false) {
                        log::warn!("nft add skip ipv4 error={error}");
                        return Err(error);
                    }
                }
                if !v6.is_empty() {
                    if let Err(error) = self.nft().add_skip_ips(v6, true) {
                        log::warn!("nft add skip ipv6 error={error}");
                        return Err(error);
                    }
                }
                Ok(())
            }
            Some(Backend::Ipt) => {
                // Go `IptAddSkipDomains` recreates the set with `Exist(true)`
                // before the batch, then returns the first add error. The
                // watchers deliberately ignore that error (the ticker/chan
                // loops only call the function), so failures never abort the
                // watcher; they are still surfaced to callers here instead of
                // being swallowed.
                let ipt = Iptables::new(&self.runner);
                ipt.ipset_create(SKIP_IPSET, "hash:ip", "inet", Some(3600), true)?;
                for addr in v4 {
                    ipt.ipset_add(SKIP_IPSET, addr, true)?;
                }
                // The ipset is IPv4-only (family inet), so IPv6 entries fail in
                // Go too; Go returns the error from the first failing add.
                for addr in v6 {
                    ipt.ipset_add(SKIP_IPSET, addr, true)?;
                }
                Ok(())
            }
            None => Err(NetfilterError::NoBackend("none".to_string())),
        }
    }

    /// `ip rule add fwmark ... table ...` + local routes (tproxy).
    pub fn add_tproxy_route(&self, fwmark: u16, route_table: u16) -> Result<(), NetfilterError> {
        for args in [
            ["-w", "net.bridge.bridge-nf-call-iptables=0"],
            ["-w", "net.bridge.bridge-nf-call-ip6tables=0"],
        ] {
            let _ = self.run("sysctl", &args);
        }
        let fwmark = fwmark.to_string();
        let route_table = route_table.to_string();
        self.run(
            "ip",
            &["rule", "add", "fwmark", &fwmark, "table", &route_table],
        )?;
        self.run(
            "ip",
            &[
                "route",
                "add",
                "local",
                "0.0.0.0/0",
                "dev",
                "lo",
                "table",
                &route_table,
            ],
        )?;
        if let Err(error) = self.run(
            "ip",
            &[
                "-6",
                "rule",
                "add",
                "fwmark",
                &fwmark,
                "table",
                &route_table,
            ],
        ) {
            log::info!("ip -6 rule add error={error}");
        }
        if let Err(error) = self.run(
            "ip",
            &[
                "-6",
                "route",
                "add",
                "local",
                "::/0",
                "dev",
                "lo",
                "table",
                &route_table,
            ],
        ) {
            log::info!("ip -6 route add error={error}");
        }
        Ok(())
    }

    /// Remove the tproxy routing rules.
    pub fn delete_tproxy_route(&self, fwmark: u16, route_table: u16) {
        let fwmark = fwmark.to_string();
        let route_table = route_table.to_string();
        let _ = self.run(
            "ip",
            &["rule", "del", "fwmark", &fwmark, "table", &route_table],
        );
        let _ = self.run("ip", &["route", "flush", "table", &route_table]);
        let _ = self.run(
            "ip",
            &[
                "-6",
                "rule",
                "del",
                "fwmark",
                &fwmark,
                "table",
                &route_table,
            ],
        );
        let _ = self.run("ip", &["-6", "route", "flush", "table", &route_table]);
    }
}

/// Detect the preferred firewall backend (mirrors `detectFirewallBackend`).
pub fn detect_backend(cfg: &Config) -> Result<Backend, NetfilterError> {
    let is_openwrt = daemon::is_open_wrt();
    if is_openwrt {
        log::info!("Detected OpenWrt environment");
    }
    let nft_available = daemon::is_command_available("nft");
    let ipt_available = daemon::is_command_available("iptables");
    let nft_tproxy_available = daemon::is_package_installed("kmod-nft-tproxy") && nft_available;
    let nft_nfqueue_available = daemon::is_package_installed("kmod-nft-queue") && nft_available;
    let tproxy_needed = cfg.server_mode == ServerMode::Tproxy;
    let nfqueue_needed = cfg.tcp_initial_window
        || cfg.tcp_timestamp
        || cfg.ipid
        || cfg.server_mode == ServerMode::Nfqueue
        || cfg.desync.reorder
        || cfg.desync.inject;

    let select_nft = || {
        if !nft_available {
            return false;
        }
        if !is_openwrt {
            return true;
        }
        if nfqueue_needed && !nft_nfqueue_available {
            return false;
        }
        if tproxy_needed && !nft_tproxy_available {
            return false;
        }
        true
    };
    if select_nft() {
        return Ok(Backend::Nft);
    }
    if ipt_available {
        return Ok(Backend::Ipt);
    }
    Err(NetfilterError::NoBackend(
        "unsupported or no firewall backend".to_string(),
    ))
}

/// Resolve domains to IPv4/IPv6 string addresses (deduplicated, in order).
pub fn resolve_domains(domains: &[&str]) -> (Vec<String>, Vec<String>) {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for domain in domains {
        let addrs = match (*domain, 0u16).to_socket_addrs() {
            Ok(addrs) => addrs.collect::<Vec<SocketAddr>>(),
            Err(error) => {
                log::warn!("resolve domain failed domain={domain} error={error}");
                continue;
            }
        };
        for addr in addrs {
            let ip = addr.ip();
            match ip {
                IpAddr::V4(ip) => push_unique(&mut v4, ip.to_string()),
                IpAddr::V6(ip) => push_unique(&mut v6, ip.to_string()),
            }
        }
    }
    (v4, v6)
}

fn push_unique(list: &mut Vec<String>, value: String) {
    if !list.contains(&value) {
        list.push(value);
    }
}

/// Base LAN CIDRs, with the WAN nexthop ranges removed and local /32s appended
/// (port of `initLanCidrs`). Initialized once, like the Go package `init`.
pub fn lan_cidrs() -> &'static [String] {
    static CIDRS: OnceLock<Vec<String>> = OnceLock::new();
    CIDRS.get_or_init(|| {
        let mut cidrs: Vec<String> = LAN_CIDRS.iter().map(|cidr| (*cidr).to_string()).collect();
        let Some(nexthops) = get_wan_nexthops() else {
            return cidrs;
        };
        let ranges: Vec<(IpAddr, u8)> = LAN_CIDRS
            .iter()
            .filter_map(|cidr| parse_cidr(cidr).ok())
            .collect();
        let wan_ips: Vec<IpAddr> = nexthops
            .iter()
            .filter_map(|nexthop| nexthop.parse::<IpAddr>().ok())
            .collect();
        let mut keep: Vec<usize> = Vec::new();
        for (index, (network, prefix)) in ranges.iter().enumerate() {
            let removed = wan_ips
                .iter()
                .any(|ip| cidr_contains(*network, *prefix, *ip));
            if !removed {
                keep.push(index);
            }
        }
        cidrs = keep
            .iter()
            .map(|index| cidrs[*index].clone())
            .collect::<Vec<String>>();
        if let Ok(local) = get_local_ipv4_cidrs() {
            for local_cidr in local {
                let Some((ip, _)) = parse_cidr(&local_cidr).ok() else {
                    continue;
                };
                let covered = keep
                    .iter()
                    .any(|index| cidr_contains(ranges[*index].0, ranges[*index].1, ip));
                if !covered {
                    cidrs.push(local_cidr);
                }
            }
        }
        cidrs
    })
}

/// `(SKIP_GIDS, SIDECAR)` from one ordered branch chain (Go `initSkipGids`).
///
/// The Go code sets both values in the same `if/else if` chain, so they can
/// never disagree; keeping them in one `OnceLock` preserves that invariant.
fn sidecar_and_gids() -> &'static (String, String) {
    static STATE: OnceLock<(String, String)> = OnceLock::new();
    STATE.get_or_init(|| {
        let (gids, sidecar) = if daemon::is_command_running("openclash") {
            ("453,7890".to_string(), OC)
        } else if daemon::is_command_running("ShellCrash") {
            ("453,65534".to_string(), SC)
        } else if daemon::is_package_installed("luci-app-openclash") {
            ("453,7890".to_string(), OC)
        } else if shellclash_exists() {
            ("453,65534".to_string(), SC)
        } else {
            ("453,7890".to_string(), OC)
        };
        (gids, sidecar.to_string())
    })
}

/// Skip GIDs string, with the sidecar specific GID appended (Go `initSkipGids`).
pub fn skip_gids() -> &'static str {
    sidecar_and_gids().0.as_str()
}

/// Sidecar type (OpenClash or ShellCrash), mirroring the Go package variable.
pub fn sidecar() -> &'static str {
    sidecar_and_gids().1.as_str()
}

/// `shellclashExists`: the `shellclash`/`shellcrash` OS user exists (Go
/// `user.Lookup`), regardless of whether the daemon is currently running.
fn shellclash_exists() -> bool {
    let Ok(passwd) = std::fs::read_to_string("/etc/passwd") else {
        return false;
    };
    passwd
        .lines()
        .any(|line| line.starts_with("shellclash:") || line.starts_with("shellcrash:"))
}

/// WAN nexthops from `ubus call network.interface.wan status`.
pub fn get_wan_nexthops() -> Option<Vec<String>> {
    let runner = crate::runner::SystemRunner;
    let output = runner
        .run(
            "ubus",
            &[
                "call".to_string(),
                "network.interface.wan".to_string(),
                "status".to_string(),
            ],
        )
        .ok()?;
    if !output.success() {
        return None;
    }
    let parsed: serde_json::Value = serde_json::from_str(&output.stdout).ok()?;
    let route = parsed.get("route")?.as_array()?;
    let nexthops: Vec<String> = route
        .iter()
        .filter_map(|entry| entry.get("nexthop")?.as_str().map(str::to_string))
        .collect();
    if nexthops.is_empty() {
        None
    } else {
        Some(nexthops)
    }
}

/// IPv4 addresses of the local interfaces as /32 CIDRs.
pub fn get_local_ipv4_cidrs() -> Result<Vec<String>, NetfilterError> {
    let mut cidrs = Vec::new();
    for (ip, prefix) in interface_addrs()? {
        if let IpAddr::V4(ip) = ip {
            let _ = prefix;
            cidrs.push(format!("{ip}/32"));
        }
    }
    Ok(cidrs)
}

/// LAN device from `ubus call network.interface.lan status` (bridge members resolved).
pub fn get_lan_device() -> Result<String, NetfilterError> {
    get_lan_device_with_runner(&crate::runner::SystemRunner)
}

/// Runner-injectable form of [`get_lan_device`] (used by the server tests and
/// by call sites that already own a [`Runner`]).
pub fn get_lan_device_with_runner(runner: &dyn Runner) -> Result<String, NetfilterError> {
    let lan_args = [
        "call".to_string(),
        "network.interface.lan".to_string(),
        "status".to_string(),
    ];
    let output = runner.run("ubus", &lan_args)?;
    if !output.success() {
        return Err(NetfilterError::Command {
            program: "ubus".to_string(),
            args: lan_args.to_vec(),
            stderr: output.stderr,
        });
    }
    let parsed: serde_json::Value = serde_json::from_str(&output.stdout)
        .map_err(|error| NetfilterError::Parse(error.to_string()))?;
    let device = parsed
        .get("device")
        .and_then(|value| value.as_str())
        .unwrap_or_default()
        .to_string();
    if device.is_empty() {
        return Err(NetfilterError::NoLanDevice);
    }
    let device_args = [
        "call".to_string(),
        "network.device".to_string(),
        "status".to_string(),
    ];
    let output = runner.run("ubus", &device_args)?;
    if !output.success() {
        // Go `GetLanDevice` returns the `exec.Command` error here instead of
        // falling back to the bridge name.
        return Err(NetfilterError::Command {
            program: "ubus".to_string(),
            args: device_args.to_vec(),
            stderr: output.stderr,
        });
    }
    let devices: serde_json::Value = serde_json::from_str(&output.stdout)
        .map_err(|error| NetfilterError::Parse(error.to_string()))?;
    let Some(entry) = devices.get(&device) else {
        return Err(NetfilterError::DeviceNotFound(device));
    };
    let is_bridge = entry.get("type").and_then(|value| value.as_str()) == Some("bridge");
    if !is_bridge {
        return Ok(device);
    }
    let members: Vec<String> = entry
        .get("bridge-members")
        .and_then(|value| value.as_array())
        .map(|members| {
            members
                .iter()
                .filter_map(|member| member.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    members
        .into_iter()
        .next()
        .ok_or(NetfilterError::EmptyBridge(device))
}

/// Whether nftables/iptables flow offload is active (`FlowOffloadEnabled`).
pub fn flow_offload_enabled() -> bool {
    flow_offload_enabled_with_runner(&crate::runner::SystemRunner)
}

/// Runner-injectable form of [`flow_offload_enabled`].
pub fn flow_offload_enabled_with_runner(runner: &dyn Runner) -> bool {
    let nft_args: Vec<String> = ["list", "chain", "inet", "fw4", "forward"]
        .iter()
        .map(|arg| (*arg).to_string())
        .collect();
    if let Ok(output) = runner.run("nft", &nft_args) {
        if output.success() && output.stdout.contains("flow add") {
            return true;
        }
    }
    let ipt_args: Vec<String> = ["-t", "filter", "-L", "forward", "--wait"]
        .iter()
        .map(|arg| (*arg).to_string())
        .collect();
    if let Ok(output) = runner.run("iptables", &ipt_args) {
        if output.success() && output.stdout.contains("FLOWOFFLOAD") {
            return true;
        }
    }
    false
}

fn parse_cidr(cidr: &str) -> Result<(IpAddr, u8), NetfilterError> {
    let (addr, prefix) = cidr
        .split_once('/')
        .ok_or_else(|| NetfilterError::Parse(format!("invalid CIDR {cidr}")))?;
    let addr: IpAddr = addr
        .parse()
        .map_err(|error: std::net::AddrParseError| NetfilterError::Parse(error.to_string()))?;
    let prefix: u8 = prefix
        .parse()
        .map_err(|error: std::num::ParseIntError| NetfilterError::Parse(error.to_string()))?;
    Ok((addr, prefix))
}

fn cidr_contains(network: IpAddr, prefix: u8, ip: IpAddr) -> bool {
    match (network, ip) {
        (IpAddr::V4(network), IpAddr::V4(ip)) => {
            let mask = if prefix >= 32 {
                u32::MAX
            } else {
                u32::MAX << (32 - prefix)
            };
            (u32::from(network) & mask) == (u32::from(ip) & mask)
        }
        (IpAddr::V6(network), IpAddr::V6(ip)) => {
            let mask = if prefix >= 128 {
                u128::MAX
            } else {
                u128::MAX << (128 - prefix)
            };
            (u128::from(network) & mask) == (u128::from(ip) & mask)
        }
        _ => false,
    }
}

/// Interface addresses with their prefixes via `getifaddrs`.
pub fn interface_addrs() -> Result<Vec<(IpAddr, u8)>, NetfilterError> {
    let mut addrs = Vec::new();
    unsafe {
        let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut ifap) != 0 {
            return Err(io::Error::last_os_error().into());
        }
        let mut current = ifap;
        while !current.is_null() {
            let ifa = &*current;
            if !ifa.ifa_addr.is_null() {
                let family = i32::from((*ifa.ifa_addr).sa_family);
                match family {
                    libc::AF_INET => {
                        let sin = ifa.ifa_addr as *const libc::sockaddr_in;
                        let octets = (*sin).sin_addr.s_addr.to_ne_bytes();
                        let ip = Ipv4Addr::new(octets[0], octets[1], octets[2], octets[3]);
                        let prefix = if ifa.ifa_netmask.is_null() {
                            32
                        } else {
                            let mask = ifa.ifa_netmask as *const libc::sockaddr_in;
                            (*mask).sin_addr.s_addr.to_be().leading_ones() as u8
                        };
                        addrs.push((IpAddr::V4(ip), prefix));
                    }
                    libc::AF_INET6 => {
                        let sin6 = ifa.ifa_addr as *const libc::sockaddr_in6;
                        let ip = Ipv6Addr::from((*sin6).sin6_addr.s6_addr);
                        let prefix = if ifa.ifa_netmask.is_null() {
                            128
                        } else {
                            let mask = ifa.ifa_netmask as *const libc::sockaddr_in6;
                            (*mask)
                                .sin6_addr
                                .s6_addr
                                .iter()
                                .map(|byte| byte.leading_ones() as u8)
                                .sum::<u8>()
                        };
                        addrs.push((IpAddr::V6(ip), prefix));
                    }
                    _ => {}
                }
            }
            current = ifa.ifa_next;
        }
        libc::freeifaddrs(ifap);
    }
    Ok(addrs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runner::MockRunner;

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

    fn ubus_args(command: &[String]) -> Option<&str> {
        if command.first().map(String::as_str) == Some("call") {
            command.get(1).map(String::as_str)
        } else {
            None
        }
    }

    #[test]
    fn lan_cidrs_base_list_matches_go() {
        assert_eq!(LAN_CIDRS.len(), 9);
        assert!(LAN_CIDRS.contains(&"192.168.0.0/16"));
        assert!(LAN6_CIDRS.contains(&"fc00::/7"));
        assert_eq!(SKIP_DOMAINS.len(), 10);
    }

    #[test]
    fn get_lan_device_errors_when_device_status_fails() {
        let mock = Arc::new(MockRunner::new().with_responder(|_, args, _| {
            Ok(match ubus_args(args) {
                Some("network.interface.lan") => ok(r#"{"device":"br-lan"}"#),
                Some("network.device") => failed("Command failed: Not found"),
                _ => failed("unexpected ubus call"),
            })
        }));
        let error = get_lan_device_with_runner(mock.as_ref()).expect_err("must fail");
        match error {
            NetfilterError::Command { program, args, .. } => {
                assert_eq!(program, "ubus");
                assert_eq!(args.get(1).map(String::as_str), Some("network.device"));
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[test]
    fn get_lan_device_errors_on_device_status_parse_error() {
        let mock = Arc::new(MockRunner::new().with_responder(|_, args, _| {
            Ok(match ubus_args(args) {
                Some("network.interface.lan") => ok(r#"{"device":"br-lan"}"#),
                Some("network.device") => ok("not json"),
                _ => failed("unexpected ubus call"),
            })
        }));
        let error = get_lan_device_with_runner(mock.as_ref()).expect_err("must fail");
        assert!(matches!(error, NetfilterError::Parse(_)));
    }

    #[test]
    fn get_lan_device_resolves_first_bridge_member() {
        let mock = Arc::new(MockRunner::new().with_responder(|_, args, _| {
            Ok(match ubus_args(args) {
                Some("network.interface.lan") => ok(r#"{"device":"br-lan"}"#),
                Some("network.device") => {
                    ok(r#"{"br-lan":{"type":"bridge","bridge-members":["eth0","eth1"]}}"#)
                }
                _ => failed("unexpected ubus call"),
            })
        }));
        assert_eq!(
            get_lan_device_with_runner(mock.as_ref()).expect("device"),
            "eth0"
        );
    }

    #[test]
    fn get_lan_device_returns_non_bridge_device() {
        let mock = Arc::new(MockRunner::new().with_responder(|_, args, _| {
            Ok(match ubus_args(args) {
                Some("network.interface.lan") => ok(r#"{"device":"eth0"}"#),
                Some("network.device") => ok(r#"{"eth0":{"type":"ethernet"}}"#),
                _ => failed("unexpected ubus call"),
            })
        }));
        assert_eq!(
            get_lan_device_with_runner(mock.as_ref()).expect("device"),
            "eth0"
        );
    }

    #[test]
    fn get_lan_device_errors_when_lan_status_fails() {
        let mock = Arc::new(MockRunner::new().with_responder(|_, args, _| {
            Ok(match ubus_args(args) {
                Some("network.interface.lan") => failed("Command failed: Not found"),
                _ => failed("unexpected ubus call"),
            })
        }));
        let error = get_lan_device_with_runner(mock.as_ref()).expect_err("must fail");
        assert!(matches!(error, NetfilterError::Command { .. }));
    }

    #[test]
    fn ipt_add_skip_ip_recreates_set_before_add() {
        let created = Arc::new(Mutex::new(false));
        let mock = Arc::new(MockRunner::new().with_responder({
            let created = created.clone();
            move |program, args, _| {
                assert_eq!(program, "ipset");
                match args.first().map(String::as_str) {
                    Some("create") => {
                        assert!(
                            args.iter().any(|arg| arg == "-exist"),
                            "create must pass -exist, args={args:?}"
                        );
                        *created.lock().expect("created") = true;
                        Ok(ok(""))
                    }
                    Some("add") => {
                        if *created.lock().expect("created") {
                            Ok(ok(""))
                        } else {
                            Ok(failed("The set with the given name does not exist"))
                        }
                    }
                    other => panic!("unexpected ipset command: {other:?}"),
                }
            }
        }));
        let firewall = Firewall::with_backend(mock.clone(), Backend::Ipt);
        firewall
            .add_skip_ip("203.0.113.7".parse().expect("ip"))
            .expect("skip ip");
        assert_eq!(
            mock.command_lines(),
            vec![
                "ipset create UA3F_SKIP_IPSET hash:ip family inet timeout 3600 -exist".to_string(),
                "ipset add UA3F_SKIP_IPSET 203.0.113.7 -exist".to_string(),
            ]
        );
    }

    #[test]
    fn ipt_add_skip_ip_reports_add_failure() {
        let mock = Arc::new(MockRunner::new().with_responder(|_, args, _| {
            Ok(match args.first().map(String::as_str) {
                Some("create") => ok(""),
                Some("add") => failed("ipset add failed"),
                other => panic!("unexpected ipset command: {other:?}"),
            })
        }));
        let firewall = Firewall::with_backend(mock, Backend::Ipt);
        let error = firewall
            .add_skip_ip("203.0.113.7".parse().expect("ip"))
            .expect_err("add must fail");
        match error {
            NetfilterError::Command { program, args, .. } => {
                assert_eq!(program, "ipset");
                assert_eq!(args.first().map(String::as_str), Some("add"));
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[test]
    fn ipt_add_skip_domains_creates_set_and_checks_v4_adds() {
        let mock = Arc::new(MockRunner::new().with_responder(|_, args, _| {
            Ok(match args.first().map(String::as_str) {
                Some("create") => ok(""),
                Some("add") if args.get(2).map(String::as_str) == Some("198.51.100.1") => ok(""),
                Some("add") => failed("ipset add failed"),
                other => panic!("unexpected ipset command: {other:?}"),
            })
        }));
        let firewall = Firewall::with_backend(mock.clone(), Backend::Ipt);
        firewall
            .add_skip_domains_resolved(&["198.51.100.1".to_string()], &[])
            .expect("domains");
        assert_eq!(
            mock.command_lines(),
            vec![
                "ipset create UA3F_SKIP_IPSET hash:ip family inet timeout 3600 -exist".to_string(),
                "ipset add UA3F_SKIP_IPSET 198.51.100.1 -exist".to_string(),
            ]
        );
    }

    #[test]
    fn ipt_add_skip_domains_does_not_ignore_v4_add_failure() {
        let mock = Arc::new(MockRunner::new().with_responder(|_, args, _| {
            Ok(match args.first().map(String::as_str) {
                Some("create") => ok(""),
                Some("add") => failed("ipset add failed"),
                other => panic!("unexpected ipset command: {other:?}"),
            })
        }));
        let firewall = Firewall::with_backend(mock, Backend::Ipt);
        let error = firewall
            .add_skip_domains_resolved(&["198.51.100.1".to_string()], &[])
            .expect_err("add must fail");
        assert!(matches!(error, NetfilterError::Command { .. }));
    }

    #[test]
    fn ipt_add_skip_domains_reports_v6_failure_like_go() {
        // The ipset family is inet, so Go's `set.Add` fails for IPv6 entries
        // and `IptAddSkipDomains` returns that error. The watcher ignores it.
        let mock = Arc::new(MockRunner::new().with_responder(|_, args, _| {
            Ok(match args.first().map(String::as_str) {
                Some("create") => ok(""),
                Some("add") if args.get(2).map(String::as_str) == Some("2001:db8::1") => {
                    failed("Syntax error: cannot parse 2001:db8::1")
                }
                Some("add") => ok(""),
                other => panic!("unexpected ipset command: {other:?}"),
            })
        }));
        let firewall = Firewall::with_backend(mock, Backend::Ipt);
        let error = firewall
            .add_skip_domains_resolved(&["198.51.100.1".to_string()], &["2001:db8::1".to_string()])
            .expect_err("v6 add must fail");
        assert!(matches!(error, NetfilterError::Command { .. }));
    }

    #[test]
    fn cidr_matching() {
        let (network, prefix) = parse_cidr("192.168.0.0/16").expect("cidr");
        assert!(cidr_contains(
            network,
            prefix,
            "192.168.1.5".parse().expect("ip")
        ));
        assert!(!cidr_contains(
            network,
            prefix,
            "10.0.0.1".parse().expect("ip")
        ));
        let (network, prefix) = parse_cidr("fc00::/7").expect("cidr");
        assert!(cidr_contains(
            network,
            prefix,
            "fd00::1".parse().expect("ip")
        ));
        assert!(!cidr_contains(
            network,
            prefix,
            "2001:db8::1".parse().expect("ip")
        ));
    }

    #[test]
    fn resolve_domains_deduplicates() {
        // `localhost` may resolve to 127.0.0.1, ::1, or both depending on
        // /etc/hosts and nsswitch; the Go original accepts all of them too.
        let (v4, v6) = resolve_domains(&["localhost", "localhost", "invalid.invalid"]);
        assert!(v4.iter().any(|ip| ip == "127.0.0.1"));
        assert!(v6.iter().all(|ip| ip == "::1"));
        let mut unique = v4.clone();
        unique.sort();
        unique.dedup();
        assert_eq!(v4, unique);
        let mut unique = v6.clone();
        unique.sort();
        unique.dedup();
        assert_eq!(v6, unique);
    }

    #[test]
    fn interface_addrs_contains_loopback() {
        let addrs = interface_addrs().expect("addrs");
        assert!(addrs
            .iter()
            .any(|(ip, _)| matches!(ip, IpAddr::V4(ip) if ip.is_loopback())));
    }

    #[test]
    fn skip_gids_and_sidecar_are_initialized() {
        assert!(skip_gids().starts_with("453,"));
        assert!(matches!(sidecar(), OC | SC));
    }
}
