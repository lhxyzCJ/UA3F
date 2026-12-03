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

/// Home-directory variable Go's `os.UserHomeDir` reads on this platform.
#[cfg(windows)]
const HOME_ENV: &str = "USERPROFILE";
#[cfg(not(windows))]
const HOME_ENV: &str = "HOME";

static LOG_DIR: OnceLock<String> = OnceLock::new();

/// Returns the platform-specific UA3F log directory, creating it if needed.
pub fn get_log_dir() -> &'static str {
    LOG_DIR.get_or_init(determine_log_dir).as_str()
}

/// Candidate directories in the same order as Go's `determineLogDir`:
///
/// * Linux: `/var/log/ua3f` first, then the home directory's `.ua3f`;
/// * every other OS: the home directory's `.ua3f` only.
///
/// The home directory uses `$HOME` (`%USERPROFILE%` on Windows) like Go's
/// `os.UserHomeDir`; an unset or empty variable is treated as no home.
///
/// The first writable candidate wins; if none work the temp directory is used.
fn preferred_log_dirs(is_linux: bool, home: Option<PathBuf>) -> Vec<PathBuf> {
    let mut dirs = Vec::with_capacity(2);
    if is_linux {
        dirs.push(PathBuf::from(LINUX_LOG_DIR));
    }
    if let Some(home) = home {
        dirs.push(home.join(".ua3f"));
    }
    dirs
}

fn determine_log_dir() -> String {
    // Go's `os.UserHomeDir` treats an empty variable as unset.
    let home = std::env::var_os(HOME_ENV)
        .filter(|home| !home.is_empty())
        .map(PathBuf::from);
    let candidates = preferred_log_dirs(cfg!(target_os = "linux"), home);
    choose_log_dir(candidates, std::env::temp_dir().join("ua3f"))
}

/// Go `os.MkdirAll(dir, 0755)`: create missing directories with mode 0755
/// (before umask); pre-existing directories are left untouched.
fn mkdir_all(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o755)
            .create(dir)
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(dir)
    }
}

/// Returns the first candidate that can be created and written to, or creates
/// and returns the fallback directory (Go's temp-directory fallback).
fn choose_log_dir(candidates: Vec<PathBuf>, fallback: PathBuf) -> String {
    for dir in candidates {
        if mkdir_all(&dir).is_err() {
            continue;
        }
        let test_file = dir.join(".write_test");
        if fs::write(&test_file, b"").is_ok() {
            let _ = fs::remove_file(&test_file);
            return dir.to_string_lossy().into_owned();
        }
    }
    let _ = mkdir_all(&fallback);
    fallback.to_string_lossy().into_owned()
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linux_prefers_var_log_then_home() {
        let dirs = preferred_log_dirs(true, Some(PathBuf::from("/home/user")));
        assert_eq!(
            dirs,
            vec![
                PathBuf::from("/var/log/ua3f"),
                PathBuf::from("/home/user/.ua3f")
            ]
        );
    }

    #[test]
    fn non_linux_prefers_home_even_if_var_log_is_writable() {
        let dirs = preferred_log_dirs(false, Some(PathBuf::from("/home/user")));
        assert_eq!(dirs, vec![PathBuf::from("/home/user/.ua3f")]);
    }

    #[test]
    fn no_home_leaves_only_the_linux_directory() {
        assert_eq!(
            preferred_log_dirs(true, None),
            vec![PathBuf::from("/var/log/ua3f")]
        );
        assert!(preferred_log_dirs(false, None).is_empty());
    }

    #[test]
    fn choose_log_dir_skips_unwritable_candidates() {
        let root = std::env::temp_dir().join(format!(
            "ua3f-paths-test-{}-{}",
            std::process::id(),
            std::thread::current().name().unwrap_or("path")
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let not_a_dir = root.join("file");
        fs::write(&not_a_dir, b"x").unwrap();
        let writable = root.join("writable");
        let fallback = root.join("fallback");

        let chosen = choose_log_dir(vec![not_a_dir.join("child"), writable.clone()], fallback);
        assert_eq!(chosen, writable.to_string_lossy());
        assert!(writable.is_dir());

        let _ = fs::remove_dir_all(&root);
    }
}
