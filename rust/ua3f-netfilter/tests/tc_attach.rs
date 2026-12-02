//! Root-only integration test for the tc offload.
//!
//! It is ignored by default because it creates a dummy interface and installs
//! real cls_bpf/TCX programs. Run it explicitly with:
//!
//! ```sh
//! sudo cargo test -p ua3f-netfilter --test tc_attach -- --ignored --nocapture
//! ```
//!
//! If the environment cannot create a dummy interface (no CAP_NET_ADMIN, e.g.
//! an unprivileged container) the test prints a skip notice and succeeds.

use std::process::Command;

use aya::programs::{SchedClassifier, TcAttachType};
use ua3f_core::config::L3RewriteConfig;
use ua3f_netfilter::bpf::iface::interface_index_from_name;
use ua3f_netfilter::bpf::{Tc, TcInterface};

fn tcx_count(index: u32) -> Option<usize> {
    SchedClassifier::query_tcx(index, TcAttachType::Egress)
        .ok()
        .map(|(_, programs)| programs.len())
}

struct DummyLink(String);

impl DummyLink {
    fn create(name: &str) -> Option<Self> {
        let status = Command::new("ip")
            .args(["link", "add", name, "type", "dummy"])
            .status()
            .ok()?;
        if !status.success() {
            return None;
        }
        // Best effort: bring the link up so tc accepts filters.
        let _ = Command::new("ip")
            .args(["link", "set", name, "up"])
            .status();
        Some(Self(name.to_string()))
    }
}

impl Drop for DummyLink {
    fn drop(&mut self) {
        let _ = Command::new("ip").args(["link", "del", &self.0]).status();
    }
}

#[test]
#[ignore = "requires root/CAP_NET_ADMIN and creates a dummy interface"]
fn attaches_tc_to_dummy_interface_and_detaches() {
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        eprintln!("skip: not running as root");
        return;
    }

    let name = format!("ua3f-tc-{}", std::process::id());
    let Some(_link) = DummyLink::create(&name) else {
        eprintln!("skip: cannot create a dummy interface (no CAP_NET_ADMIN?)");
        return;
    };
    let Some(index) = interface_index_from_name(&name) else {
        eprintln!("skip: dummy interface has no index");
        return;
    };

    let cfg = L3RewriteConfig {
        ttl: true,
        ttl_value: 64,
        ipid: true,
        tcpwin: true,
        tcpts: true,
        block_quic: true,
        ..Default::default()
    };
    let baseline = tcx_count(index);
    let mut tc = Tc::load(&cfg).expect("load tc object");
    tc.attach_to(&[TcInterface {
        name: name.clone(),
        index,
    }])
    .expect("attach tc to dummy");

    if let Some(baseline) = baseline {
        let attached = tcx_count(index).expect("query tcx after attach");
        assert_eq!(
            attached,
            baseline + 5,
            "all five TCX programs must be attached"
        );
    }

    let attached = Command::new("tc")
        .args(["filter", "show", "dev", &name, "egress"])
        .output()
        .expect("tc filter show");
    eprintln!(
        "tc filter show exit={:?} stdout={}",
        attached.status.code(),
        String::from_utf8_lossy(&attached.stdout)
    );

    tc.close();
    if let Some(baseline) = baseline {
        let detached = tcx_count(index).expect("query tcx after detach");
        assert_eq!(detached, baseline, "close() must detach every TCX program");
    }
    // Dropping the handle is the actual detach path; close() already dropped
    // the Ebpf object, so this must not panic or double-detach.
    drop(tc);

    // Exercise the classic cls_bpf fallback too: the filters are visible to
    // `tc` and must disappear when the loader is closed.
    let mut classic = Tc::load(&cfg).expect("load tc object");
    classic
        .attach_classic_to(&[TcInterface {
            name: name.clone(),
            index,
        }])
        .expect("classic attach");
    let output = Command::new("tc")
        .args(["filter", "show", "dev", &name, "egress"])
        .output()
        .expect("tc filter show classic");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("bpf"),
        "classic filters must be visible: {stdout}"
    );
    classic.close();
    let output = Command::new("tc")
        .args(["filter", "show", "dev", &name, "egress"])
        .output()
        .expect("tc filter show after classic detach");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        !stdout.contains("bpf"),
        "classic filters must be detached: {stdout}"
    );
}
