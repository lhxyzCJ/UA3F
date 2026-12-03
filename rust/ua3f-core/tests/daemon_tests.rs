//! Port of `internal/daemon` behavior tests (probes that are safe to run in
//! a normal build environment; privilege-changing paths are exercised only via
//! their pure helpers).

use ua3f_core::config::ServerMode;
use ua3f_core::daemon::{
    determine_group, get_group_id, is_command_available, is_command_running, is_package_installed,
    set_oom_score_adj, DaemonError,
};

#[test]
fn test_is_command_available() {
    assert!(is_command_available("sh"));
    assert!(is_command_available("ls"));
    assert!(!is_command_available("ua3f-definitely-missing-command"));
}

#[test]
fn test_is_command_running() {
    assert!(!is_command_running("ua3f-definitely-not-running"));
}

#[test]
fn test_is_package_installed_unknown() {
    assert!(!is_package_installed("ua3f-definitely-not-installed"));
}

#[test]
fn test_set_oom_score_adj_rejects_out_of_range() {
    assert!(matches!(
        set_oom_score_adj(1001),
        Err(DaemonError::OomScoreAdjOutOfRange(1001))
    ));
    assert!(matches!(
        set_oom_score_adj(-1001),
        Err(DaemonError::OomScoreAdjOutOfRange(-1001))
    ));
}

#[test]
fn test_set_oom_score_adj_accepts_zero() {
    assert!(set_oom_score_adj(0).is_ok());
}

#[test]
fn test_get_group_id_root() {
    assert_eq!(get_group_id("root").unwrap(), 0);
}

#[test]
fn test_get_group_id_unknown() {
    assert!(matches!(
        get_group_id("ua3f-definitely-not-a-group"),
        Err(DaemonError::GroupNotFound(_))
    ));
}

#[test]
fn test_determine_group_for_privileged_modes() {
    assert_eq!(determine_group(ServerMode::Redirect), "root");
    assert_eq!(determine_group(ServerMode::Nfqueue), "root");
}
