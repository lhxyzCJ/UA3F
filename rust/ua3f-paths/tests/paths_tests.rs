//! Tests for the ported `internal/log/path.go`.

use ua3f_paths::{
    filepath_join, get_log_dir, get_log_file_path, get_stats_file_path, LOG_FILE_NAME,
};

#[test]
fn test_filepath_join_matches_go() {
    // Cases checked against Go's filepath.Join.
    assert_eq!(filepath_join(&["", ""]), "");
    assert_eq!(filepath_join(&["/var/log/ua3f", ""]), "/var/log/ua3f");
    assert_eq!(
        filepath_join(&["/var/log/ua3f", "./x/**/*.json"]),
        "/var/log/ua3f/x/**/*.json"
    );
    assert_eq!(filepath_join(&["/a", "/b"]), "/a/b");
    assert_eq!(filepath_join(&["/a/b", "../c"]), "/a/c");
    assert_eq!(filepath_join(&["/../x"]), "/x");
    assert_eq!(filepath_join(&["a", "../../b"]), "../b");
    assert_eq!(filepath_join(&["a//b/", "c"]), "a/b/c");
    assert_eq!(filepath_join(&["", "/abs"]), "/abs");
    assert_eq!(filepath_join(&["/", "x"]), "/x");
    assert_eq!(filepath_join(&["a/.."]), ".");
}

#[test]
fn test_log_paths() {
    let dir = get_log_dir();
    assert!(!dir.is_empty());
    assert_eq!(
        get_log_file_path(),
        std::path::Path::new(dir).join(LOG_FILE_NAME)
    );

    let stats = get_stats_file_path("./x/**/*.json");
    assert_eq!(stats.to_string_lossy(), format!("{dir}/x/**/*.json"));

    assert_eq!(get_stats_file_path(""), std::path::Path::new(dir));
}
