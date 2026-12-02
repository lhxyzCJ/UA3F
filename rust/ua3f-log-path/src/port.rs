//! The Rust port of `internal/log/path.go`.
//!
//! The implementation lives in the `ua3f-paths` crate (the same functions, already covered by
//! its own tests); this crate is the rust-anything bridge that checks the port against the
//! recorded behavior of the Go original.

#![forbid(unsafe_code)]

use ua3f_paths;

/// Port of `GetLogDir` (`internal/log/path.go:19`).
pub fn get_log_dir() -> Result<String, String> {
    Ok(ua3f_paths::get_log_dir().to_string())
}

/// Port of `GetLogFilePath` (`internal/log/path.go:74`).
pub fn get_log_file_path() -> Result<String, String> {
    Ok(ua3f_paths::get_log_file_path()
        .to_string_lossy()
        .into_owned())
}

/// Port of `GetStatsFilePath` (`internal/log/path.go:79`).
pub fn get_stats_file_path(name: String) -> Result<String, String> {
    Ok(ua3f_paths::get_stats_file_path(&name)
        .to_string_lossy()
        .into_owned())
}
