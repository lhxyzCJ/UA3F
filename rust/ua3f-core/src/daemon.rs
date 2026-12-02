//! Port of `internal/daemon/`.
//!
//! Startup helpers: OpenWrt detection, command/package probes, OOM score
//! adjustment and the group drop for the redirect/NFQUEUE proxy modes.

use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use thiserror::Error;

use crate::config::{Config, ServerMode};

/// Errors returned by the daemon helpers.
#[derive(Debug, Error)]
pub enum DaemonError {
    #[error("SetUserGroup: {0}")]
    SetUserGroup(String),

    #[error("OOM score adj value {0} out of range (-1000 to 1000)")]
    OomScoreAdjOutOfRange(i32),

    #[error("failed to open /proc/self/oom_score_adj: {0}")]
    OomScoreAdjOpen(#[source] std::io::Error),

    #[error("failed to write to /proc/self/oom_score_adj: {0}")]
    OomScoreAdjWrite(#[source] std::io::Error),

    #[error("syscall.Setgid: {0}")]
    SetGid(#[source] std::io::Error),

    #[error("failed to open /etc/group: {0}")]
    GroupFileOpen(#[source] std::io::Error),

    #[error("failed to parse GID for group {group}: {source}")]
    GroupIdParse {
        group: String,
        #[source]
        source: std::num::ParseIntError,
    },

    #[error("group {0} not found")]
    GroupNotFound(String),
}

/// Runs the daemon startup sequence (`DaemonSetup`).
pub fn daemon_setup(cfg: &Config) -> Result<(), DaemonError> {
    if is_open_wrt() {
        if let Err(error) = set_oom_score_adj(-900) {
            log::warn!("SetOOMScoreAdj error={}", error);
        }
    }
    set_user_group(cfg).map_err(|error| DaemonError::SetUserGroup(error.to_string()))
}

/// Detects OpenWrt (`IsOpenWrt`): release file, os-release, or its package
/// manager commands.
pub fn is_open_wrt() -> bool {
    if Path::new("/etc/openwrt_release").exists() {
        return true;
    }

    if let Ok(data) = fs::read_to_string("/etc/os-release") {
        if data.contains("OpenWrt") {
            return true;
        }
    }

    ["uci", "opkg", "apk"]
        .iter()
        .any(|command| is_command_available(command))
}

/// Reports whether `command` is on `PATH` (`IsCommandAvailable`).
pub fn is_command_available(command: &str) -> bool {
    use std::os::unix::fs::PermissionsExt;

    let path = std::env::var_os("PATH").unwrap_or_default();
    std::env::split_paths(&path).any(|dir| {
        let candidate = dir.join(command);
        match fs::metadata(&candidate) {
            Ok(metadata) => metadata.is_file() && metadata.permissions().mode() & 0o111 != 0,
            Err(_) => false,
        }
    })
}

/// Reports whether a process matching `pattern` is running (`IsCommandRunning`).
pub fn is_command_running(pattern: &str) -> bool {
    Command::new("pgrep")
        .arg("-f")
        .arg(pattern)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|status| status.success())
        .unwrap_or(false)
}

/// Reports whether `package` is installed via opkg or apk (`IsPackageInstalled`).
pub fn is_package_installed(package: &str) -> bool {
    if is_command_available("opkg") {
        if let Ok(output) = Command::new("opkg")
            .args(["list-installed", package])
            .output()
        {
            return String::from_utf8_lossy(&output.stdout).contains(package);
        }
        return false;
    }

    if is_command_available("apk") {
        if let Ok(output) = Command::new("apk")
            .args(["info", "-e", package])
            .output()
        {
            return String::from_utf8_lossy(&output.stdout).contains(package);
        }
        return false;
    }

    false
}

/// Writes the process OOM score adjustment (`SetOOMScoreAdj`).
pub fn set_oom_score_adj(value: i32) -> Result<(), DaemonError> {
    if !(-1000..=1000).contains(&value) {
        return Err(DaemonError::OomScoreAdjOutOfRange(value));
    }

    let mut file = fs::OpenOptions::new()
        .write(true)
        .open("/proc/self/oom_score_adj")
        .map_err(DaemonError::OomScoreAdjOpen)?;
    file.write_all(value.to_string().as_bytes())
        .map_err(DaemonError::OomScoreAdjWrite)
}

/// Drops the process group to the one UA3F should run as (`SetUserGroup`).
pub fn set_user_group(cfg: &Config) -> Result<(), DaemonError> {
    let group_name = determine_group(cfg.server_mode);
    if group_name.is_empty() {
        return Ok(());
    }

    let gid = match get_group_id(&group_name) {
        Ok(gid) => gid,
        Err(error) => {
            log::warn!("getGroupID group={} error={}", group_name, error);
            return Ok(());
        }
    };

    if unsafe { libc::setgid(gid as libc::gid_t) } != 0 {
        let error = std::io::Error::last_os_error();
        if error.kind() == std::io::ErrorKind::PermissionDenied {
            log::warn!(
                "syscall.Setgid group={} gid={} error={}",
                group_name,
                gid,
                error
            );
            return Ok(());
        }
        return Err(DaemonError::SetGid(error));
    }

    log::info!("Setup user group group={} gid={}", group_name, gid);
    Ok(())
}

/// Picks the group to run as for the configured server mode (`determineGroup`).
pub fn determine_group(server_mode: ServerMode) -> String {
    if server_mode == ServerMode::Redirect || server_mode == ServerMode::Nfqueue {
        return "root".to_string();
    }

    if is_command_running("openclash") {
        return "nogroup".to_string();
    }

    if is_command_running("ShellCrash") {
        return "shellcrash".to_string();
    }

    if is_package_installed("luci-app-openclash") {
        return "nogroup".to_string();
    }

    if shell_clash_exists() {
        return "shellcrash".to_string();
    }

    "nogroup".to_string()
}

fn shell_clash_exists() -> bool {
    user_exists("shellclash") || user_exists("shellcrash")
}

fn user_exists(username: &str) -> bool {
    Command::new("id")
        .args(["-u", username])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|status| status.success())
        .unwrap_or(false)
}

/// Looks up a group's GID in `/etc/group` (`getGroupID`).
pub fn get_group_id(group_name: &str) -> Result<u32, DaemonError> {
    if group_name == "root" {
        return Ok(0);
    }

    let content = fs::read_to_string("/etc/group").map_err(DaemonError::GroupFileOpen)?;
    for line in content.lines() {
        let parts: Vec<&str> = line.split(':').collect();
        if parts.len() >= 3 && parts[0] == group_name {
            return parts[2].parse::<u32>().map_err(|source| DaemonError::GroupIdParse {
                group: group_name.to_string(),
                source,
            });
        }
    }
    Err(DaemonError::GroupNotFound(group_name.to_string()))
}
