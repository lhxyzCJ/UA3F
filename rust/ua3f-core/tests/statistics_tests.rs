//! Port of `internal/statistics` behavior tests.

use std::fs;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use tempfile::tempdir;
use ua3f_core::sniff::Protocol;
use ua3f_core::statistics::{
    ConnectionRecord, ConnectionRecordList, PassThroughRecord, PassThroughRecordList, Record,
    Recorder, RewriteRecord, RewriteRecordList,
};

fn read_dump(path: &std::path::Path) -> String {
    fs::read_to_string(path).unwrap()
}

#[test]
fn test_rewrite_record_list_dumps_by_count() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("rewrite_stats");
    let list = RewriteRecordList::new(&path);
    let now = SystemTime::now();

    list.add_at(RewriteRecord::new("a.example", "old-a", "new-a"), now);
    list.add_at(RewriteRecord::new("b.example", "old-b", "new-b"), now);
    list.add_at(RewriteRecord::new("a.example", "old-a2", "new-a2"), now);
    list.dump();

    assert_eq!(
        read_dump(&path),
        "a.example 2 old-a2SEQSEQnew-a2\nb.example 1 old-bSEQSEQnew-b\n"
    );
}

#[test]
fn test_pass_through_record_list_normalizes_curl_and_skips_empty() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("pass_stats");
    let list = PassThroughRecordList::new(&path);
    let now = SystemTime::now();

    list.add_at(PassThroughRecord::new("1.1.1.1", "a:80", ""), now);
    list.add_at(PassThroughRecord::new("1.1.1.1", "a:80", "curl/8.0"), now);
    list.add_at(PassThroughRecord::new("2.2.2.2", "b:443", "curl/7.1"), now);
    list.add_at(
        PassThroughRecord::new("3.3.3.3", "c:80", "Mozilla/5.0"),
        now,
    );
    list.dump();

    assert_eq!(
        read_dump(&path),
        "2.2.2.2 b:443 2 curl/*\n3.3.3.3 c:80 1 Mozilla/5.0\n"
    );
}

#[test]
fn test_connection_record_list_keeps_start_time_and_updates_protocol() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("conn_stats");
    let list = ConnectionRecordList::new(&path);
    let now = SystemTime::now();

    list.add_at(ConnectionRecord::new(Protocol::Tcp, "1.1.1.1", "a:80"), now);
    list.add_at(
        ConnectionRecord::new(Protocol::Https, "1.1.1.1", "a:80"),
        now + Duration::from_secs(1),
    );
    list.add_at(ConnectionRecord::new(Protocol::Ssh, "2.2.2.2", "b:22"), now);
    list.dump_at(now + Duration::from_secs(10));

    let dumped = read_dump(&path);
    let lines: Vec<&str> = dumped.lines().collect();
    assert_eq!(lines.len(), 2);
    // Sorted newest first: the first record's start time is `now`, the second is also `now`.
    assert!(lines.contains(&"HTTPS 1.1.1.1 a:80 10"));
    assert!(lines.contains(&"SSH 2.2.2.2 b:22 10"));
}

#[test]
fn test_connection_record_list_remove() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("conn_stats");
    let list = ConnectionRecordList::new(&path);
    let now = SystemTime::now();

    let record = ConnectionRecord::new(Protocol::Http, "1.1.1.1", "a:80");
    list.add_at(record.clone(), now);
    list.remove(&record);
    list.dump();
    assert_eq!(read_dump(&path), "");
}

#[test]
fn test_connection_removal_is_event_driven() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("conn_stats");
    let list = Arc::new(ConnectionRecordList::new(&path));
    list.run();

    let record = ConnectionRecord::new(Protocol::Tcp, "1.1.1.1", "a:80");
    list.add(record.clone());
    list.queue_remove(record);

    // Without an event-driven remove this would only happen on the next 5 s
    // dump tick; allow generous scheduling time but well below that.
    let started = Instant::now();
    loop {
        list.dump();
        if read_dump(&path).is_empty() {
            break;
        }
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "removed connection was still listed"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn test_cleanup_drops_old_records() {
    let dir = tempdir().unwrap();
    let now = SystemTime::now();

    let rewrite = RewriteRecordList::new(dir.path().join("rewrite_stats"));
    rewrite.add_at(
        RewriteRecord::new("old.example", "a", "b"),
        now - Duration::from_secs(25 * 60 * 60),
    );
    rewrite.add_at(RewriteRecord::new("new.example", "a", "b"), now);
    rewrite.cleanup_at(now);
    rewrite.dump();
    assert_eq!(read_dump(rewrite.dump_file()), "new.example 1 aSEQSEQb\n");

    let pass = PassThroughRecordList::new(dir.path().join("pass_stats"));
    pass.add_at(
        PassThroughRecord::new("1.1.1.1", "a:80", "old/1"),
        now - Duration::from_secs(25 * 60 * 60),
    );
    pass.add_at(PassThroughRecord::new("1.1.1.1", "a:80", "new/1"), now);
    pass.cleanup_at(now);
    pass.dump();
    assert_eq!(read_dump(pass.dump_file()), "1.1.1.1 a:80 1 new/1\n");

    let conn = ConnectionRecordList::new(dir.path().join("conn_stats"));
    conn.add_at(
        ConnectionRecord::new(Protocol::Tcp, "1.1.1.1", "a:80"),
        now - Duration::from_secs(25 * 60 * 60),
    );
    conn.cleanup_at(now);
    conn.dump();
    assert_eq!(read_dump(conn.dump_file()), "");
}

#[test]
fn test_recorder_paths_and_dispatch() {
    let recorder = Recorder::new();
    assert!(recorder
        .rewrite_record_list
        .dump_file()
        .to_string_lossy()
        .ends_with("rewrite_stats"));
    assert!(recorder
        .pass_through_record_list
        .dump_file()
        .to_string_lossy()
        .ends_with("pass_stats"));
    assert!(recorder
        .connection_record_list
        .dump_file()
        .to_string_lossy()
        .ends_with("conn_stats"));

    recorder.add_record(Record::Rewrite(RewriteRecord::new("a", "b", "c")));
    recorder.add_record(Record::PassThrough(PassThroughRecord::new("1", "2", "ua")));
    recorder.add_record(Record::Connection(ConnectionRecord::new(
        Protocol::Tcp,
        "1",
        "2",
    )));
}
