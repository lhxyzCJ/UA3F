//! iptables/ipset command helpers (port of `internal/netfilter/iptables.go`).
//!
//! Go uses go-iptables (netlink); this port shells out to the `iptables` and
//! `ipset` binaries with the same rule arguments.

use std::sync::Arc;

use crate::firewall::NetfilterError;
use crate::runner::{RunOutput, Runner};

/// `! -i br-lan -j RETURN`
pub const IPT_RULE_IGNORE_BR_LAN: &[&str] = &["!", "-i", "br-lan", "-j", "RETURN"];
/// `-m conntrack --ctdir REPLY -j RETURN`
pub const IPT_RULE_IGNORE_REPLY: &[&str] = &["-m", "conntrack", "--ctdir", "REPLY", "-j", "RETURN"];
/// `-m set --match-set UA3F_LAN dst -j RETURN`
pub const IPT_RULE_IGNORE_LAN: &[&str] = &[
    "-m",
    "set",
    "--match-set",
    "UA3F_LAN",
    "dst",
    "-j",
    "RETURN",
];
/// `-m set --match-set UA3F_SKIP_IPSET dst -j RETURN`
pub const IPT_RULE_IGNORE_IP: &[&str] = &[
    "-m",
    "set",
    "--match-set",
    "UA3F_SKIP_IPSET",
    "dst",
    "-j",
    "RETURN",
];
/// `-p tcp -m multiport --dports 22,51080,51090 -j RETURN`
pub const IPT_RULE_IGNORE_PORTS: &[&str] = &[
    "-p",
    "tcp",
    "-m",
    "multiport",
    "--dports",
    "22,51080,51090",
    "-j",
    "RETURN",
];

/// Minimum `ipset` major version accepted by Go's `ipset.Check`.
const IPSET_MIN_MAJOR_VERSION: u32 = 6;

/// Parses the major version from an `ipset --version` line such as
/// `ipset v7.15, protocol version: 7`.
fn parse_ipset_major_version(output: &str) -> Option<u32> {
    let (_, rest) = output.split_once('v')?;
    let (major, _) = rest.split_once('.')?;
    major.parse().ok()
}

/// Whether `ipset --version` reports a supported version. The binary may print
/// its version to stdout or stderr.
fn ipset_version_supported(output: &RunOutput) -> bool {
    if !output.success() {
        return false;
    }
    parse_ipset_major_version(&output.stdout)
        .or_else(|| parse_ipset_major_version(&output.stderr))
        .is_some_and(|major| major >= IPSET_MIN_MAJOR_VERSION)
}

/// iptables/ipset command helper.
pub struct Iptables<'a> {
    runner: &'a Arc<dyn Runner>,
}

impl<'a> Iptables<'a> {
    pub fn new(runner: &'a Arc<dyn Runner>) -> Self {
        Self { runner }
    }

    fn run(&self, program: &str, args: &[&str]) -> Result<(), NetfilterError> {
        let mut owned: Vec<String> = args.iter().map(|arg| (*arg).to_string()).collect();
        // go-iptables passes `--wait` to every iptables/ip6tables invocation
        // (xtables 1.4.20+), serializing on the xtables lock instead of failing
        // with "Another app is currently holding the xtables lock". `ipset`
        // does not understand the flag, so it must not be added there.
        if matches!(program, "iptables" | "ip6tables") {
            owned.push("--wait".to_string());
        }
        let output = self.runner.run(program, &owned)?;
        if !output.success() {
            return Err(NetfilterError::Command {
                program: program.to_string(),
                args: owned,
                stderr: output.stderr,
            });
        }
        Ok(())
    }

    /// `iptables -t <table> -A <chain> <rule...>`
    pub fn append(&self, table: &str, chain: &str, rule: &[&str]) -> Result<(), NetfilterError> {
        let mut args = vec!["-t", table, "-A", chain];
        args.extend_from_slice(rule);
        self.run("iptables", &args)
    }

    /// `iptables -t <table> -I <chain> <position> <rule...>`
    pub fn insert(
        &self,
        table: &str,
        chain: &str,
        position: i32,
        rule: &[&str],
    ) -> Result<(), NetfilterError> {
        let position = position.to_string();
        let mut args = vec!["-t", table, "-I", chain, position.as_str()];
        args.extend_from_slice(rule);
        self.run("iptables", &args)
    }

    /// `iptables -t <table> -D <chain> <rule...>`
    pub fn delete(&self, table: &str, chain: &str, rule: &[&str]) -> Result<(), NetfilterError> {
        let mut args = vec!["-t", table, "-D", chain];
        args.extend_from_slice(rule);
        self.run("iptables", &args)
    }

    /// `iptables -t <table> -N <chain>`
    pub fn new_chain(&self, table: &str, chain: &str) -> Result<(), NetfilterError> {
        self.run("iptables", &["-t", table, "-N", chain])
    }

    /// `iptables -t <table> -F <chain>` then `-X <chain>`.
    pub fn clear_and_delete_chain(&self, table: &str, chain: &str) {
        let _ = self.run("iptables", &["-t", table, "-F", chain]);
        let _ = self.run("iptables", &["-t", table, "-X", chain]);
    }

    /// Whether the `ipset` binary is usable (`ipset --version`).
    pub fn ipset_check(&self) -> bool {
        match self.runner.run("ipset", &["--version".to_string()]) {
            Ok(output) => ipset_version_supported(&output),
            Err(_) => false,
        }
    }

    /// `ipset create <name> <type> family <family> [timeout N] [exist]`.
    pub fn ipset_create(
        &self,
        name: &str,
        set_type: &str,
        family: &str,
        timeout: Option<u64>,
        exist: bool,
    ) -> Result<(), NetfilterError> {
        let timeout = timeout.map(|value| value.to_string());
        let mut args: Vec<&str> = vec!["create", name, set_type, "family", family];
        if let Some(timeout) = timeout.as_deref() {
            args.extend_from_slice(&["timeout", timeout]);
        }
        if exist {
            args.push("-exist");
        }
        self.run("ipset", &args)
    }

    /// `ipset add <name> <entry> [-exist]`.
    pub fn ipset_add(&self, name: &str, entry: &str, exist: bool) -> Result<(), NetfilterError> {
        let mut args = vec!["add", name, entry];
        if exist {
            args.push("-exist");
        }
        self.run("ipset", &args)
    }

    /// `ipset destroy <name>`.
    pub fn ipset_destroy(&self, name: &str) -> Result<(), NetfilterError> {
        self.run("ipset", &["destroy", name])
    }

    /// `ipset flush <name>`.
    pub fn ipset_flush(&self, name: &str) -> Result<(), NetfilterError> {
        self.run("ipset", &["flush", name])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runner::MockRunner;

    #[test]
    fn append_renders_iptables_command_with_wait() {
        let mock = Arc::new(MockRunner::new());
        let runner: Arc<dyn Runner> = mock.clone();
        let ipt = Iptables::new(&runner);
        ipt.append("nat", "UA3F", IPT_RULE_IGNORE_BR_LAN)
            .expect("append");
        assert_eq!(
            mock.command_lines(),
            vec!["iptables -t nat -A UA3F ! -i br-lan -j RETURN --wait".to_string()]
        );
        assert_eq!(
            mock.invocations()[0].args.last().map(String::as_str),
            Some("--wait")
        );
    }

    #[test]
    fn insert_and_delete_render_positions_with_wait() {
        let mock = Arc::new(MockRunner::new());
        let runner: Arc<dyn Runner> = mock.clone();
        let ipt = Iptables::new(&runner);
        ipt.insert("nat", "PREROUTING", 1, &["-p", "tcp", "-j", "UA3F"])
            .expect("insert");
        ipt.delete("nat", "PREROUTING", &["-p", "tcp", "-j", "UA3F"])
            .expect("delete");
        assert_eq!(
            mock.command_lines(),
            vec![
                "iptables -t nat -I PREROUTING 1 -p tcp -j UA3F --wait".to_string(),
                "iptables -t nat -D PREROUTING -p tcp -j UA3F --wait".to_string(),
            ]
        );
    }

    #[test]
    fn new_and_clear_chain_render_wait() {
        let mock = Arc::new(MockRunner::new());
        let runner: Arc<dyn Runner> = mock.clone();
        let ipt = Iptables::new(&runner);
        ipt.new_chain("mangle", "UA3F").expect("new chain");
        ipt.clear_and_delete_chain("mangle", "UA3F");
        assert_eq!(
            mock.command_lines(),
            vec![
                "iptables -t mangle -N UA3F --wait".to_string(),
                "iptables -t mangle -F UA3F --wait".to_string(),
                "iptables -t mangle -X UA3F --wait".to_string(),
            ]
        );
    }

    #[test]
    fn every_iptables_invocation_carries_wait() {
        let mock = Arc::new(MockRunner::new());
        let runner: Arc<dyn Runner> = mock.clone();
        let ipt = Iptables::new(&runner);
        ipt.append("mangle", "UA3F", &["-j", "RETURN"])
            .expect("append");
        ipt.insert("mangle", "PREROUTING", 1, &["-j", "UA3F"])
            .expect("insert");
        ipt.delete("mangle", "PREROUTING", &["-j", "UA3F"])
            .expect("delete");
        ipt.new_chain("mangle", "UA3F").expect("new chain");
        ipt.clear_and_delete_chain("mangle", "UA3F");
        for invocation in mock.invocations() {
            assert_eq!(invocation.program, "iptables");
            assert_eq!(
                invocation.args.last().map(String::as_str),
                Some("--wait"),
                "args={:?}",
                invocation.args
            );
        }
    }

    #[test]
    fn ip6tables_invocations_also_carry_wait() {
        let mock = Arc::new(MockRunner::new());
        let runner: Arc<dyn Runner> = mock.clone();
        let ipt = Iptables::new(&runner);
        ipt.run("ip6tables", &["-t", "mangle", "-N", "UA3F"])
            .expect("ip6tables");
        assert_eq!(
            mock.command_lines(),
            vec!["ip6tables -t mangle -N UA3F --wait".to_string()]
        );
    }

    #[test]
    fn ipset_commands_do_not_get_wait() {
        let mock = Arc::new(MockRunner::new());
        let runner: Arc<dyn Runner> = mock.clone();
        let ipt = Iptables::new(&runner);
        ipt.ipset_create("UA3F_LAN", "hash:net", "inet", None, false)
            .expect("create");
        ipt.ipset_create("UA3F_SKIP_IPSET", "hash:ip", "inet", Some(3600), true)
            .expect("create exist");
        ipt.ipset_add("UA3F_LAN", "10.0.0.0/8", true).expect("add");
        ipt.ipset_destroy("UA3F_LAN").expect("destroy");
        assert_eq!(
            mock.command_lines(),
            vec![
                "ipset create UA3F_LAN hash:net family inet".to_string(),
                "ipset create UA3F_SKIP_IPSET hash:ip family inet timeout 3600 -exist".to_string(),
                "ipset add UA3F_LAN 10.0.0.0/8 -exist".to_string(),
                "ipset destroy UA3F_LAN".to_string(),
            ]
        );
        for invocation in mock.invocations() {
            assert_eq!(invocation.program, "ipset");
            assert!(!invocation.args.iter().any(|arg| arg == "--wait"));
        }
    }

    #[test]
    fn ipset_version_requires_major_six() {
        let supported = |stdout: &str| {
            ipset_version_supported(&RunOutput {
                status: Some(0),
                stdout: stdout.to_string(),
                stderr: String::new(),
            })
        };
        assert!(supported("ipset v7.15, protocol version: 7"));
        assert!(supported("ipset v6.0, protocol version: 6"));
        assert!(!supported("ipset v5.4, protocol version: 5"));
        assert!(!supported("not an ipset version"));
    }

    #[test]
    fn ipset_version_reads_stderr_and_requires_success() {
        let output = RunOutput {
            status: Some(0),
            stdout: String::new(),
            stderr: "ipset v7.15, protocol version: 7".to_string(),
        };
        assert!(ipset_version_supported(&output));
        let output = RunOutput {
            status: Some(1),
            stdout: "ipset v7.15, protocol version: 7".to_string(),
            stderr: String::new(),
        };
        assert!(!ipset_version_supported(&output));
        let output = RunOutput {
            status: Some(0),
            stdout: String::new(),
            stderr: String::new(),
        };
        assert!(!ipset_version_supported(&output));
    }
}
