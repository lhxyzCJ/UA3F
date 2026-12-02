//! Injects the Go-compatible application version (the Go build script uses
//! `git describe --tags --always`; the Rust binary reports the same string).

use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=../../.git/HEAD");
    let version = Command::new("git")
        .args(["describe", "--tags", "--always"])
        .output()
        .ok()
        .filter(|output| output.status.success())
        .map(|output| String::from_utf8_lossy(&output.stdout).trim().to_string())
        .filter(|version| !version.is_empty())
        .unwrap_or_else(|| "Development".to_string());
    println!("cargo:rustc-env=UA3F_VERSION={version}");
}
