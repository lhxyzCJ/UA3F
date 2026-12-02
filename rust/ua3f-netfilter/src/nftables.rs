//! nftables rule helpers (port of `internal/netfilter/nftables.go`).
//!
//! The Go code builds a `knftables.Transaction` and applies it over netlink.
//! This port renders the same transaction as an `nft -f -` script and pipes it
//! to the binary (DECISIONS A20).

use std::sync::Arc;

use crate::firewall::{
    lan_cidrs, NetfilterError, NftTable, FAKEIP_RANGE, LAN6_CIDRS, LANSET, SKIP_IPSET, SKIP_PORTS,
};
use crate::runner::Runner;

/// `meta l4proto != tcp return`
pub fn nft_rule_ignore_not_tcp() -> String {
    "meta l4proto != tcp return".to_string()
}

/// `iifname != "br-lan" return`
pub fn nft_rule_ignore_not_br_lan() -> String {
    "iifname != \"br-lan\" return".to_string()
}

/// `ct direction reply return`
pub fn nft_rule_ignore_reply() -> String {
    "ct direction reply return".to_string()
}

/// `ip daddr @UA3F_LAN return`
pub fn nft_rule_ignore_lan() -> String {
    format!("ip daddr @{LANSET} return")
}

/// `ip6 daddr @UA3F_LAN_6 return`
pub fn nft_rule_ignore_lan6() -> String {
    format!("ip6 daddr @{LANSET}_6 return")
}

/// `ip daddr @UA3F_SKIP_IPSET return`
pub fn nft_rule_ignore_ip() -> String {
    format!("ip daddr @{SKIP_IPSET} return")
}

/// `ip6 daddr @UA3F_SKIP_IPSET_6 return`
pub fn nft_rule_ignore_ip6() -> String {
    format!("ip6 daddr @{SKIP_IPSET}_6 return")
}

/// `tcp dport { 22,51080,51090 } return`
pub fn nft_rule_ignore_ports() -> String {
    format!("tcp dport {{ {SKIP_PORTS} }} return")
}

/// `ip daddr { 198.18.0.0/16,198.18.0.1/15,28.0.0.1/8 } return`
pub fn nft_rule_ignore_fake_ip() -> String {
    format!("ip daddr {{ {FAKEIP_RANGE} }} return")
}

/// nftables transaction helper bound to one table.
pub struct Nft<'a> {
    runner: &'a Arc<dyn Runner>,
    table: NftTable,
}

impl<'a> Nft<'a> {
    pub fn new(runner: &'a Arc<dyn Runner>, table: NftTable) -> Self {
        Self { runner, table }
    }

    pub fn table(&self) -> &NftTable {
        &self.table
    }

    /// Execute a transaction script with `nft -f -`.
    pub fn run_script(&self, lines: &[String]) -> Result<(), NetfilterError> {
        let script = lines.join("\n");
        let output =
            self.runner
                .run_with_stdin("nft", &["-f".to_string(), "-".to_string()], &script)?;
        if !output.success() {
            return Err(NetfilterError::Command {
                program: "nft".to_string(),
                args: vec!["-f".to_string(), "-".to_string()],
                stderr: output.stderr,
            });
        }
        Ok(())
    }

    /// Add the `UA3F_LAN` IPv4 interval set and its elements.
    pub fn add_lan_ip(&self, lines: &mut Vec<String>) {
        let table = &self.table;
        lines.push(format!(
            "add set {} {} {} {{ type ipv4_addr; flags interval; auto-merge; }}",
            table.family, table.name, LANSET
        ));
        for cidr in lan_cidrs() {
            lines.push(format!(
                "add element {} {} {} {{ {} }}",
                table.family, table.name, LANSET, cidr
            ));
        }
    }

    /// Add the `UA3F_LAN_6` IPv6 interval set and its elements.
    pub fn add_lan_ip6(&self, lines: &mut Vec<String>) {
        let table = &self.table;
        lines.push(format!(
            "add set {} {} {}_6 {{ type ipv6_addr; flags interval; auto-merge; }}",
            table.family, table.name, LANSET
        ));
        for cidr in LAN6_CIDRS {
            lines.push(format!(
                "add element {} {} {}_6 {{ {} }}",
                table.family, table.name, LANSET, cidr
            ));
        }
    }

    /// Add the `UA3F_SKIP_IPSET` IPv4 timeout set.
    pub fn add_skip_ip(&self, lines: &mut Vec<String>) {
        let table = &self.table;
        lines.push(format!(
            "add set {} {} {} {{ type ipv4_addr; flags timeout; timeout 1h; }}",
            table.family, table.name, SKIP_IPSET
        ));
    }

    /// Add the `UA3F_SKIP_IPSET_6` IPv6 timeout set.
    pub fn add_skip_ip6(&self, lines: &mut Vec<String>) {
        let table = &self.table;
        lines.push(format!(
            "add set {} {} {}_6 {{ type ipv6_addr; flags timeout; timeout 1h; }}",
            table.family, table.name, SKIP_IPSET
        ));
    }

    /// Add addresses to the IPv4/IPv6 skip set.
    pub fn add_skip_ips(&self, addrs: &[String], ipv6: bool) -> Result<(), NetfilterError> {
        if addrs.is_empty() {
            return Ok(());
        }
        let set = if ipv6 {
            format!("{SKIP_IPSET}_6")
        } else {
            SKIP_IPSET.to_string()
        };
        let lines: Vec<String> = addrs
            .iter()
            .map(|addr| {
                format!(
                    "add element {} {} {} {{ {} }}",
                    self.table.family, self.table.name, set, addr
                )
            })
            .collect();
        self.run_script(&lines)
    }

    /// Delete the whole table.
    pub fn delete_table(&self) -> Result<(), NetfilterError> {
        self.run_script(&[format!(
            "delete table {} {}",
            self.table.family, self.table.name
        )])
    }

    /// Check whether `@ih` header expressions are supported (`nft -c -f -`).
    pub fn ih_available(&self) -> bool {
        let script = format!(
            "table {} UA3F_TEST_IH {{\n chain UA3F_TEST_IH {{ type filter hook postrouting priority mangle; meta l4proto tcp ct direction original ct state established @ih,0,8 & 0 == 0 counter accept; }}\n}}\n",
            self.table.family
        );
        match self.runner.run_with_stdin(
            "nft",
            &["-c".to_string(), "-f".to_string(), "-".to_string()],
            &script,
        ) {
            Ok(output) if output.success() => true,
            Ok(output) => {
                log::info!("@ih match not available: {}", output.stderr);
                false
            }
            Err(error) => {
                log::error!("@ih check failed: {error}");
                false
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn add_lan_ip_uses_the_resolved_cidrs() {
        let table = NftTable::default();
        let runner: Arc<dyn Runner> = Arc::new(crate::runner::SystemRunner);
        let nft = Nft::new(&runner, table);
        let mut lines = Vec::new();
        nft.add_lan_ip(&mut lines);
        assert!(
            lines.iter().any(|line| line.contains("192.168.0.0/16")),
            "lines={lines:?}"
        );
        assert!(
            lines
                .iter()
                .any(|line| line.contains("add set inet UA3F UA3F_LAN")),
            "lines={lines:?}"
        );
    }

    #[test]
    fn rule_strings_match_go() {
        assert_eq!(nft_rule_ignore_not_tcp(), "meta l4proto != tcp return");
        assert_eq!(nft_rule_ignore_not_br_lan(), "iifname != \"br-lan\" return");
        assert_eq!(nft_rule_ignore_reply(), "ct direction reply return");
        assert_eq!(nft_rule_ignore_lan(), "ip daddr @UA3F_LAN return");
        assert_eq!(nft_rule_ignore_lan6(), "ip6 daddr @UA3F_LAN_6 return");
        assert_eq!(nft_rule_ignore_ip(), "ip daddr @UA3F_SKIP_IPSET return");
        assert_eq!(nft_rule_ignore_ip6(), "ip6 daddr @UA3F_SKIP_IPSET_6 return");
        assert_eq!(
            nft_rule_ignore_ports(),
            "tcp dport { 22,51080,51090 } return"
        );
        assert_eq!(
            nft_rule_ignore_fake_ip(),
            "ip daddr { 198.18.0.0/16,198.18.0.1/15,28.0.0.1/8 } return"
        );
    }
}
