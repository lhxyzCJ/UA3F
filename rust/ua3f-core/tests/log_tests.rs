//! Port of `internal/log` tests plus coverage for the Rust-only rotation writer.

use std::io::Read;
use std::time::Duration;

use ua3f_core::log::{
    get_log_dir, get_log_file_path, get_os_info, get_stats_file_path, load_local_location,
    Broadcaster, LocalLocation, RollingFile,
};

#[test]
fn test_broadcaster_fans_out_to_all_subscribers() {
    let broadcaster = Broadcaster::new();
    let first = broadcaster.subscribe();
    let second = broadcaster.subscribe();

    assert_eq!(broadcaster.write(b"hello\n"), 6);

    assert_eq!(first.recv_timeout(Duration::from_secs(1)).unwrap(), b"hello\n");
    assert_eq!(second.recv_timeout(Duration::from_secs(1)).unwrap(), b"hello\n");
}

#[test]
fn test_broadcaster_drops_disconnected_subscribers() {
    let broadcaster = Broadcaster::new();
    let first = broadcaster.subscribe();
    let second = broadcaster.subscribe();

    drop(first);
    assert_eq!(broadcaster.write(b"one\n"), 4);
    assert_eq!(broadcaster.write(b"two\n"), 4);

    // The surviving subscriber still receives every line.
    assert_eq!(second.recv_timeout(Duration::from_secs(1)).unwrap(), b"one\n");
    assert_eq!(second.recv_timeout(Duration::from_secs(1)).unwrap(), b"two\n");
}

#[test]
fn test_rolling_file_rotates_and_shifts_backups() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ua3f.log");
    let mut file = RollingFile::new(&path, 32, 2, 0, false).unwrap();

    file.write_all(&[b'a'; 20]).unwrap();
    file.write_all(&[b'b'; 20]).unwrap(); // 40 > 32 -> rotate
    assert_eq!(std::fs::read(&path).unwrap().len(), 20);
    assert_eq!(std::fs::read(dir.path().join("ua3f.log.1")).unwrap().len(), 20);

    file.write_all(&[b'c'; 20]).unwrap(); // 40 > 32 -> rotate again
    assert_eq!(std::fs::read(&path).unwrap().len(), 20);
    assert_eq!(std::fs::read(dir.path().join("ua3f.log.1")).unwrap().len(), 20);
    assert_eq!(std::fs::read(dir.path().join("ua3f.log.2")).unwrap().len(), 20);
    assert!(!dir.path().join("ua3f.log.3").exists());
}

#[test]
fn test_rolling_file_compresses_backups() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ua3f.log");
    let mut file = RollingFile::new(&path, 16, 3, 0, true).unwrap();

    file.write_all(b"0123456789").unwrap();
    file.write_all(b"0123456789").unwrap(); // rotate

    let gzip_path = dir.path().join("ua3f.log.1.gz");
    assert!(gzip_path.exists(), "rotated backup should be gzipped");
    assert!(!dir.path().join("ua3f.log.1").exists());

    let mut decoder = flate2::read::GzDecoder::new(std::fs::File::open(gzip_path).unwrap());
    let mut content = String::new();
    decoder.read_to_string(&mut content).unwrap();
    assert_eq!(content, "0123456789");
}

#[test]
fn test_log_paths() {
    let dir = get_log_dir();
    assert!(!dir.is_empty());
    assert_eq!(get_log_file_path(), std::path::Path::new(dir).join("ua3f.log"));
    assert_eq!(
        get_stats_file_path("stats.json"),
        std::path::Path::new(dir).join("stats.json")
    );
}

#[test]
fn test_local_location() {
    // Whatever the host has, the result must be one of the ported variants.
    match load_local_location() {
        LocalLocation::SystemLocal | LocalLocation::Utc | LocalLocation::Fixed(_) => {}
    }
}

#[test]
fn test_os_info_has_uname_fields() {
    let info = get_os_info();
    let keys: Vec<&str> = info.iter().map(|(key, _)| key.as_str()).collect();
    assert!(keys.contains(&"GOOS"));
    assert!(keys.contains(&"GOARCH"));
    assert!(keys.contains(&"sysname"));
    assert!(keys.contains(&"machine"));
    assert!(info.iter().all(|(_, value)| !value.is_empty()));
}


