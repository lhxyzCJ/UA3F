//! Injects the application version.
//!
//! The Go source defaults to `Development`; release builds override
//! `main.appVersion` with `-ldflags -X`. The Rust build mirrors that contract:
//! `UA3F_VERSION` is used when set, otherwise the binary reports
//! `Development` like a plain `go build`.

fn main() {
    println!("cargo:rerun-if-env-changed=UA3F_VERSION");
    let version = std::env::var("UA3F_VERSION")
        .ok()
        .map(|version| version.trim().to_string())
        .filter(|version| !version.is_empty())
        .unwrap_or_else(|| "Development".to_string());
    println!("cargo:rustc-env=UA3F_VERSION={version}");
}
