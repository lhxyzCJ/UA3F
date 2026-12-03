//! Firewall setup tests for the REDIRECT server mode.

use std::sync::Arc;

use ua3f_core::config::Config;
use ua3f_core::statistics::Recorder;
use ua3f_netfilter::{Backend, MockRunner, RunOutput, Runner};
use ua3f_rewrite::rewrite::new_rewriter;

use ua3f_server::redirect::RedirectServer;

fn build_server(
    backend: Backend,
    include_lan_routes: bool,
    port: i32,
) -> (RedirectServer, Arc<MockRunner>) {
    let mock = Arc::new(MockRunner::new().with_responder(|program, args, _| {
        let stdout = if program == "ipset" && args.len() == 1 && args[0] == "--version" {
            "ipset v7.15, protocol version: 7".to_string()
        } else {
            String::new()
        };
        Ok(RunOutput {
            status: Some(0),
            stdout,
            stderr: String::new(),
        })
    }));
    let runner: Arc<dyn Runner> = mock.clone();
    let cfg = Config {
        port,
        include_lan_routes,
        ..Default::default()
    };
    let recorder = Arc::new(Recorder::new());
    let rewriter = new_rewriter(&cfg, Some(recorder.clone())).expect("rewriter");
    let server = RedirectServer::with_runner_and_backend(
        Arc::new(cfg),
        rewriter,
        recorder,
        None,
        runner,
        Some(backend),
    );
    (server, mock)
}

fn has_command(lines: &[String], expected: &str) -> bool {
    lines
        .iter()
        .any(|line| line.strip_suffix(" --wait").unwrap_or(line) == expected)
}

#[test]
fn iptables_setup_renders_expected_rules() {
    let (server, mock) = build_server(Backend::Ipt, false, 1122);
    let firewall = server.firewall().clone();
    firewall
        .setup(&server.base_config(), &server)
        .expect("setup");
    let lines = mock.command_lines();
    assert!(lines.contains(&"ipset create UA3F_LAN hash:net family inet".to_string()));
    assert!(lines
        .contains(&"ipset create UA3F_SKIP_IPSET hash:ip family inet timeout 3600".to_string()));
    assert!(has_command(&lines, "iptables -t nat -N UA3F"));
    assert!(has_command(
        &lines,
        "iptables -t nat -I PREROUTING 1 -p tcp -j UA3F"
    ));
    assert!(has_command(
        &lines,
        "iptables -t nat -A UA3F ! -i br-lan -j RETURN"
    ));
    assert!(has_command(
        &lines,
        "iptables -t nat -A UA3F -m set --match-set UA3F_LAN dst -j RETURN"
    ));
    assert!(has_command(
        &lines,
        "iptables -t nat -A UA3F -p tcp -j REDIRECT --to-ports 1122"
    ));
}

#[test]
fn iptables_setup_includes_lan_routes_when_configured() {
    let (server, mock) = build_server(Backend::Ipt, true, 1123);
    let firewall = server.firewall().clone();
    firewall
        .setup(&server.base_config(), &server)
        .expect("setup");
    let lines = mock.command_lines();
    assert!(!has_command(
        &lines,
        "iptables -t nat -A UA3F -m set --match-set UA3F_LAN dst -j RETURN"
    ));
}

#[test]
fn nftables_setup_renders_expected_script() {
    let (server, mock) = build_server(Backend::Nft, false, 1124);
    let firewall = server.firewall().clone();
    firewall
        .setup(&server.base_config(), &server)
        .expect("setup");
    let invocations = mock.invocations();
    let script = invocations
        .iter()
        .filter_map(|invocation| invocation.stdin.clone())
        .collect::<Vec<String>>()
        .join("\n");
    assert!(script.contains("add table inet UA3F"));
    assert!(script
        .contains("add set inet UA3F UA3F_LAN { type ipv4_addr; flags interval; auto-merge; }"));
    assert!(script.contains(
        "add chain inet UA3F PREROUTING { type nat hook prerouting priority dstnat - 20; }"
    ));
    assert!(script.contains("add rule inet UA3F PREROUTING iifname != \"br-lan\" return"));
    assert!(script.contains("add rule inet UA3F PREROUTING ip daddr @UA3F_SKIP_IPSET return"));
    assert!(script
        .contains("add rule inet UA3F PREROUTING tcp dport != {22} counter redirect to :1124"));
}

#[test]
fn nftables_cleanup_deletes_the_table() {
    let (server, mock) = build_server(Backend::Nft, false, 1125);
    let firewall = server.firewall().clone();
    firewall
        .setup(&server.base_config(), &server)
        .expect("setup");
    mock.clear();
    firewall.cleanup(&server).expect("cleanup");
    let invocations = mock.invocations();
    let script = invocations
        .iter()
        .filter_map(|invocation| invocation.stdin.clone())
        .collect::<Vec<String>>()
        .join("\n");
    assert!(script.contains("delete table inet UA3F"));
}
