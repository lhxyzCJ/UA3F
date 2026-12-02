//! Port of `internal/log` tests plus coverage for the Rust-only rotation writer.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

use chrono::Local;
use ua3f_core::config::{Config, MitMConfig, Rule};
use ua3f_core::log::{
    config_log_attrs, encode_text_line, get_log_dir, get_log_file_path, get_os_info,
    get_stats_file_path, go_arch, load_local_location, log_header, set_log_conf, Attr, Broadcaster,
    LocalLocation, RollingFile, GO_TOOLCHAIN_VERSION,
};

fn backups(dir: &Path) -> Vec<PathBuf> {
    let mut paths: Vec<PathBuf> = std::fs::read_dir(dir)
        .unwrap()
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with("ua3f-") && name.contains(".log"))
        })
        .collect();
    paths.sort();
    paths
}

fn backup_stamp(offset_seconds: i64) -> String {
    (Local::now() + chrono::Duration::seconds(offset_seconds))
        .format("%Y-%m-%dT%H-%M-%S%.3f")
        .to_string()
}

fn receive_line_containing(receiver: &std::sync::mpsc::Receiver<Vec<u8>>, needle: &str) -> String {
    for _ in 0..10 {
        let line = receiver
            .recv_timeout(Duration::from_secs(1))
            .expect("expected a log line");
        let line = String::from_utf8(line).unwrap();
        if line.contains(needle) {
            return line;
        }
    }
    panic!("did not receive a line containing {needle:?}");
}

#[test]
fn test_broadcaster_fans_out_to_all_subscribers() {
    let broadcaster = Broadcaster::new();
    let first = broadcaster.subscribe();
    let second = broadcaster.subscribe();

    assert_eq!(broadcaster.write(b"hello\n"), 6);

    assert_eq!(
        first.recv_timeout(Duration::from_secs(1)).unwrap(),
        b"hello\n"
    );
    assert_eq!(
        second.recv_timeout(Duration::from_secs(1)).unwrap(),
        b"hello\n"
    );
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
    assert_eq!(
        second.recv_timeout(Duration::from_secs(1)).unwrap(),
        b"one\n"
    );
    assert_eq!(
        second.recv_timeout(Duration::from_secs(1)).unwrap(),
        b"two\n"
    );
}

#[test]
fn test_text_handler_quoting_and_group_flattening() {
    let attrs = vec![
        Attr::str("plain", "abc-123"),
        Attr::str("spaced key", "spaced value"),
        Attr::str("empty", ""),
        Attr::bool("flag", true),
        Attr::u64("count", 8),
        Attr::str("escaped", "a\"b\\c\nd\te"),
        Attr::str("path", r"C:\logs"),
        Attr::group(
            "L3 Rewrite",
            vec![Attr::u64("TTL Value", 64), Attr::bool("Set TTL", false)],
        ),
        Attr::group("", vec![Attr::str("inlined", "yes")]),
    ];

    let line = encode_text_line("2026-01-01 00:00:00", "INFO", "hello world", &attrs);

    assert!(line
        .starts_with("time=\"2026-01-01 00:00:00\" level=INFO msg=\"hello world\" plain=abc-123 "));
    assert!(line.contains("\"spaced key\"=\"spaced value\""));
    assert!(line.contains("empty=\"\""));
    assert!(line.contains("flag=true count=8"));
    assert!(
        line.contains(r#"escaped="a\"b\\c\nd\te""#),
        "unexpected escaping in {line:?}"
    );
    // A lone backslash does not force quoting in Go's TextHandler; it is only
    // escaped when another character requires quotes.
    assert!(line.contains(r"path=C:\logs"));
    assert!(line.contains("\"L3 Rewrite.TTL Value\"=64"));
    assert!(line.contains("\"L3 Rewrite.Set TTL\"=false"));
    assert!(line.contains(" inlined=yes"));
    assert!(line.ends_with('\n'));
}

#[test]
fn test_config_log_value_matches_go_text_handler() {
    let cfg = Config::default();
    let mut attrs = vec![Attr::str("version", "Development")];
    attrs.extend(config_log_attrs(&cfg));

    let line = encode_text_line(
        "2026-01-01 00:00:00",
        "INFO",
        "UA3F: Advanced HTTP Header Rewriting Tool",
        &attrs,
    );

    assert_eq!(
        line,
        concat!(
            "time=\"2026-01-01 00:00:00\" level=INFO ",
            "msg=\"UA3F: Advanced HTTP Header Rewriting Tool\" ",
            "version=Development ",
            "\"Log Level\"=info \"Server Mode\"=SOCKS5 \"Bind Address\"=127.0.0.1 ",
            "\"Rewrite Mode\"=GLOBAL User-Agent=FFF \"User-Agent Regex\"=\"\" ",
            "\"User-Agent Partial Replace\"=false \"Include LAN Routes\"=false ",
            "\"Set TTL\"=false \"Set IP ID\"=false \"Delete TCP Timestamp\"=false ",
            "\"Set TCP Initial Window\"=false \"BPF Offload\"=false ",
            "\"L3 Rewrite.Set TTL\"=false \"L3 Rewrite.TTL Value\"=64 ",
            "\"L3 Rewrite.Set IP ID\"=false \"L3 Rewrite.Delete TCP Timestamp\"=false ",
            "\"L3 Rewrite.Set TCP Initial Window\"=false ",
            "Desync.Reorder=false \"Desync.Reorder Bytes\"=1500 ",
            "\"Desync.Reorder Packets\"=8 Desync.Inject=false \"Desync.Inject TTL\"=3 ",
            "MitM.Enabled=false MitM.Hostname=\"\" \"MitM.Insecure Skip Verify\"=false\n"
        )
    );
}

#[test]
fn test_log_header_never_contains_ca_rules_or_api_credentials() {
    let cfg = Config {
        api_server: "127.0.0.1:19999".to_string(),
        api_server_secret: "API-SECRET-VALUE".to_string(),
        mitm: MitMConfig {
            ca_p12: "CA-P12-VALUE".to_string(),
            ca_p12_base64: "CA-P12-BASE64-VALUE".to_string(),
            ca_passphrase: "CA-PASSPHRASE-VALUE".to_string(),
            ..MitMConfig::default()
        },
        header_rules: vec![Rule {
            match_value: "RULE-MATCH-SECRET".to_string(),
            action: "DIRECT".to_string(),
            ..Rule::default()
        }],
        ..Config::default()
    };

    let broadcaster = set_log_conf("info");
    let receiver = broadcaster.subscribe();
    log_header("9.9.9", &cfg);

    let header = receive_line_containing(
        &receiver,
        "msg=\"UA3F: Advanced HTTP Header Rewriting Tool\"",
    );
    assert!(header.contains("version=9.9.9"));
    assert!(header.contains("\"Log Level\"=info"));
    assert!(header.contains("MitM.Enabled=false"));
    assert!(header.contains("MitM.Hostname=\"\""));
    for secret in [
        "CA-P12-VALUE",
        "CA-P12-BASE64-VALUE",
        "CA-PASSPHRASE-VALUE",
        "API-SECRET-VALUE",
        "RULE-MATCH-SECRET",
        "127.0.0.1:19999",
    ] {
        assert!(
            !header.contains(secret),
            "header leaked {secret:?}: {header}"
        );
    }
    for key in ["ca-p12", "ca-passphrase", "api-server", "header-rewrite"] {
        assert!(
            !header.contains(key),
            "header leaked field {key:?}: {header}"
        );
    }

    let os_info = receive_line_containing(&receiver, "msg=\"OS Info\"");
    assert!(os_info.contains(&format!("GOOS={}", std::env::consts::OS)));
    assert!(os_info.contains(&format!("GOARCH={}", go_arch())));
    assert!(os_info.contains(&format!("\"Go Version\"={GO_TOOLCHAIN_VERSION}")));
    assert!(os_info.contains("sysname="));

    let log_file = receive_line_containing(&receiver, "msg=\"Log file\"");
    assert!(
        log_file.contains("msg=\"Log file\" path="),
        "Log file must be a message plus a path attribute: {log_file:?}"
    );
    assert!(log_file.contains("ua3f.log"));
}

#[test]
fn test_rolling_file_creates_new_files_0600() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ua3f.log");

    let _file = RollingFile::new(&path, 1024, 2, 0, false).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "new log files must be private");
    }
}

#[test]
fn test_rolling_file_preserves_existing_mode_on_open_and_rotation() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ua3f.log");
    std::fs::write(&path, b"0123456789").unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();

        let mut file = RollingFile::new(&path, 16, 2, 0, false).unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o640,
            "opening an existing log must keep its mode"
        );

        file.write_all(b"0123456789").unwrap(); // rotates
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o640,
            "the new current log must inherit the old mode"
        );
        let backup = backups(dir.path())
            .into_iter()
            .find(|path| path.extension().is_some_and(|ext| ext == "log"))
            .expect("expected a timestamped backup");
        assert_eq!(
            std::fs::metadata(backup).unwrap().permissions().mode() & 0o777,
            0o640,
            "the renamed backup keeps the old mode"
        );
    }
}

#[test]
fn test_rolling_file_rotates_to_timestamped_backups() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ua3f.log");
    let mut file = RollingFile::new(&path, 32, 2, 0, false).unwrap();

    file.write_all(&[b'a'; 20]).unwrap();
    file.write_all(&[b'b'; 20]).unwrap(); // 40 > 32 -> rotate
    assert_eq!(std::fs::read(&path).unwrap(), [b'b'; 20]);

    let first = backups(dir.path());
    assert_eq!(first.len(), 1);
    let name = first[0].file_name().unwrap().to_str().unwrap();
    assert!(name.starts_with("ua3f-"), "unexpected backup name {name}");
    assert!(name.ends_with(".log"), "unexpected backup name {name}");
    assert_eq!(std::fs::read(&first[0]).unwrap(), [b'a'; 20]);

    // Timestamp resolution is one millisecond; space the rotations so the
    // backup names stay unique (lumberjack also overwrites on a same-ms name).
    std::thread::sleep(Duration::from_millis(5));
    file.write_all(&[b'c'; 20]).unwrap(); // rotate again
    std::thread::sleep(Duration::from_millis(5));
    file.write_all(&[b'd'; 20]).unwrap(); // rotate again; max_backups=2 prunes

    let remaining = backups(dir.path());
    assert_eq!(remaining.len(), 2, "max_backups must prune old rotations");
    let mut contents: Vec<Vec<u8>> = remaining
        .iter()
        .map(|p| std::fs::read(p).unwrap())
        .collect();
    contents.sort();
    assert_eq!(contents, vec![vec![b'b'; 20], vec![b'c'; 20]]);
}

#[test]
fn test_rolling_file_compresses_backups() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ua3f.log");
    let mut file = RollingFile::new(&path, 16, 3, 0, true).unwrap();

    file.write_all(b"0123456789").unwrap();
    file.write_all(b"0123456789").unwrap(); // rotate

    let gzip_path = backups(dir.path())
        .into_iter()
        .find(|path| path.extension().is_some_and(|ext| ext == "gz"))
        .expect("rotated backup should be gzipped");
    let name = gzip_path.file_name().unwrap().to_str().unwrap();
    assert!(name.starts_with("ua3f-") && name.ends_with(".log.gz"));

    let mut decoder = flate2::read::GzDecoder::new(std::fs::File::open(gzip_path).unwrap());
    let mut content = String::new();
    decoder.read_to_string(&mut content).unwrap();
    assert_eq!(content, "0123456789");
}

#[test]
fn test_rolling_file_prunes_backups_on_open() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ua3f.log");

    // Eight days old: past MaxAge=7 regardless of the local/UTC offset quirk
    // in lumberjack's timestamp parsing.
    let old = dir
        .path()
        .join(format!("ua3f-{}.log", backup_stamp(-8 * 24 * 3600)));
    let recent = dir.path().join(format!("ua3f-{}.log", backup_stamp(-3600)));
    std::fs::write(&old, b"old").unwrap();
    std::fs::write(&recent, b"recent").unwrap();

    let _file = RollingFile::new(&path, 1024, 5, 7, true).unwrap();

    assert!(!old.exists(), "aged backups must be pruned on open");
    let gz = recent.with_extension("log.gz");
    assert!(gz.exists(), "remaining backups must be compressed on open");
    let mut decoder = flate2::read::GzDecoder::new(std::fs::File::open(gz).unwrap());
    let mut content = String::new();
    decoder.read_to_string(&mut content).unwrap();
    assert_eq!(content, "recent");
}

#[test]
fn test_rolling_file_prunes_by_max_backups_on_open() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ua3f.log");

    let mut created = Vec::new();
    for index in 1..=4 {
        let backup = dir
            .path()
            .join(format!("ua3f-{}.log", backup_stamp(-index * 3600)));
        std::fs::write(&backup, format!("backup-{index}")).unwrap();
        created.push(backup);
    }

    let _file = RollingFile::new(&path, 1024, 2, 0, false).unwrap();

    // The list is sorted newest first, so the two oldest are removed.
    assert!(!created[2].exists());
    assert!(!created[3].exists());
    assert!(created[0].exists());
    assert!(created[1].exists());
}

#[test]
fn test_rolling_file_rejects_a_single_write_larger_than_max_size() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ua3f.log");
    let mut file = RollingFile::new(&path, 8, 2, 0, false).unwrap();

    let error = file.write_all(b"123456789").unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    assert!(error.to_string().contains("exceeds maximum file size"));
    assert!(std::fs::read(&path).unwrap().is_empty());
    assert!(backups(dir.path()).is_empty());
}

#[test]
fn test_log_paths() {
    let dir = get_log_dir();
    assert!(!dir.is_empty());
    assert_eq!(
        get_log_file_path(),
        std::path::Path::new(dir).join("ua3f.log")
    );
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
fn test_os_info_has_go_compatible_fields() {
    let info = get_os_info();
    let keys: Vec<&str> = info.iter().map(|(key, _)| key.as_str()).collect();
    assert!(keys.contains(&"GOOS"));
    assert!(keys.contains(&"GOARCH"));
    assert!(keys.contains(&"Go Version"));
    assert!(keys.contains(&"sysname"));
    assert!(keys.contains(&"machine"));
    assert!(info.iter().all(|(_, value)| !value.is_empty()));

    let value = |key: &str| {
        info.iter()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value.as_str())
            .unwrap()
    };
    assert_eq!(value("GOOS"), std::env::consts::OS);
    assert_eq!(value("GOARCH"), go_arch());
    assert_eq!(value("Go Version"), GO_TOOLCHAIN_VERSION);
    assert!(!keys.contains(&"Version"), "Go has no OS-info Version key");
}
