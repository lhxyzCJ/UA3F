//! Firewall backends (iptables/ipset and nftables) used by the redirect,
//! tproxy, nfqueue and desync server modes.

pub mod bpf;
pub mod firewall;
pub mod iptables;
pub mod nftables;
pub mod runner;

pub use firewall::{
    detect_backend, flow_offload_enabled, flow_offload_enabled_with_runner, get_lan_device,
    get_lan_device_with_runner, get_local_ipv4_cidrs, get_wan_nexthops, interface_addrs, lan_cidrs,
    resolve_domains, sidecar, skip_gids, Backend, Firewall, FirewallHooks, NetfilterError,
    NftTable, DESYNC_INJECT_QUEUE, DESYNC_REORDER_QUEUE, FAKEIP_RANGE, HELPER_QUEUE, LAN6_CIDRS,
    LANSET, LAN_CIDRS, NFT, OC, SC, SKIP_DOMAINS, SKIP_IPSET, SKIP_PORTS,
};
pub use iptables::{
    Iptables, IPT_RULE_IGNORE_BR_LAN, IPT_RULE_IGNORE_IP, IPT_RULE_IGNORE_LAN,
    IPT_RULE_IGNORE_PORTS, IPT_RULE_IGNORE_REPLY,
};
pub use nftables::{
    nft_rule_ignore_fake_ip, nft_rule_ignore_ip, nft_rule_ignore_ip6, nft_rule_ignore_lan,
    nft_rule_ignore_lan6, nft_rule_ignore_not_br_lan, nft_rule_ignore_not_tcp,
    nft_rule_ignore_ports, nft_rule_ignore_reply, Nft,
};
pub use runner::{MockRunner, RunOutput, Runner, SystemRunner};
