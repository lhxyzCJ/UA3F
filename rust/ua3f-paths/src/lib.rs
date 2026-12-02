//! Port of `internal/log/path.go`.
//!
//! Kept in its own crate so the rust-anything bridge for `internal/log/path.go`
//! can depend on it without pulling in the process-spawning parts of `ua3f-core`
//! (the bridge's `runtime` check treats a port as the port plus its path
//! dependencies).

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// Linux log directory (mirrors `determineLogDir`).
pub const LINUX_LOG_DIR: &str = "/var/log/ua3f";
/// Main log file name.
pub const LOG_FILE_NAME: &str = "ua3f.log";

static LOG_DIR: OnceLock<String> = OnceLock::new();

/// Returns the platform-specific UA3F log directory, creating it if needed.
pub fn get_log_dir() -> &'static str {
    LOG_DIR.get_or_init(determine_log_dir).as_str()
}

fn determine_log_dir() -> String {
    // Linux: prefer /var/log/ua3f when it is writable.
    if Path::new(LINUX_LOG_DIR).is_dir() || fs::create_dir_all(LINUX_LOG_DIR).is_ok() {
        let test_file = Path::new(LINUX_LOG_DIR).join(".write_test");
        if fs::write(&test_file, b"").is_ok() {
            let _ = fs::remove_file(&test_file);
            return LINUX_LOG_DIR.to_string();
        }
    }
    user_log_dir()
}

fn user_log_dir() -> String {
    if let Some(home) = std::env::var_os("HOME") {
        let dir = Path::new(&home).join(".ua3f");
        if fs::create_dir_all(&dir).is_ok() {
            return dir.to_string_lossy().into_owned();
        }
    }
    std::env::temp_dir().join("ua3f").to_string_lossy().into_owned()
}

/// Full path of the main log file.
pub fn get_log_file_path() -> PathBuf {
    PathBuf::from(filepath_join(&[get_log_dir(), LOG_FILE_NAME]))
}

/// Full path of a named stats file inside the log directory.
pub fn get_stats_file_path(name: &str) -> PathBuf {
    PathBuf::from(filepath_join(&[get_log_dir(), name]))
}

/// Go `filepath.Join`: join the non-empty parts with `/`, then clean the result lexically.
///
/// `Path::join` in Rust does not clean the result (`/dir` + `./x` stays `/dir/./x` and
/// `/dir` + `""` keeps a trailing slash), while Go's `filepath.Join` always calls `Clean`.
pub fn filepath_join(parts: &[&str]) -> String {
    // Go `filepath.Join` returns "" when every element is empty (it only
    // cleans once a non-empty element is found).
    if parts.iter().all(|part| part.is_empty()) {
        return String::new();
    }
    let joined = parts
        .iter()
        .filter(|part| !part.is_empty())
        .copied()
        .collect::<Vec<_>>()
        .join("/");
    clean_filepath(&joined)
}

/// Go `filepath.Clean`, for Unix paths.
fn clean_filepath(path: &str) -> String {
    if path.is_empty() {
        return ".".to_string();
    }
    let rooted = path.starts_with('/');
    let mut components: Vec<&str> = Vec::new();
    for component in path.split('/') {
        match component {
            "" | "." => {}
            ".." => {
                if components.last().is_some_and(|last| *last != "..") {
                    components.pop();
                } else if !rooted {
                    components.push("..");
                }
            }
            _ => components.push(component),
        }
    }
    let mut cleaned = String::new();
    if rooted {
        cleaned.push('/');
    }
    cleaned.push_str(&components.join("/"));
    if cleaned.is_empty() {
        ".".to_string()
    } else {
        cleaned
    }
}
