//! Port of `internal/statistics/`.
//!
//! Three record lists (rewrites, pass-throughs, connections) feed from
//! non-blocking channels, dump their state to a stats file every five seconds
//! and drop records older than a day.

use std::collections::HashMap;
use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, RecvTimeoutError, SyncSender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use crate::log;
use crate::sniff::Protocol;

/// How often a list dumps itself (`dumpInterval`).
pub const DUMP_INTERVAL: Duration = Duration::from_secs(5);
/// How old a record may get before it is dropped (`cleanupInterval`).
pub const CLEANUP_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);
/// Channel capacity (`make(chan *T, 100)`).
const CHANNEL_CAPACITY: usize = 100;

// ---------------------------------------------------------------------------
// Records
// ---------------------------------------------------------------------------

/// `statistics.RewriteRecord`.
#[derive(Debug, Clone)]
pub struct RewriteRecord {
    pub last_seen: SystemTime,
    pub host: String,
    pub original_ua: String,
    pub mocked_ua: String,
    pub count: u64,
}

impl RewriteRecord {
    /// The record as the Go call sites build it (zero time and count; `Add` fills them).
    pub fn new(
        host: impl Into<String>,
        original_ua: impl Into<String>,
        mocked_ua: impl Into<String>,
    ) -> Self {
        Self {
            last_seen: SystemTime::now(),
            host: host.into(),
            original_ua: original_ua.into(),
            mocked_ua: mocked_ua.into(),
            count: 0,
        }
    }
}

/// `statistics.PassThroughRecord`.
#[derive(Debug, Clone)]
pub struct PassThroughRecord {
    pub last_seen: SystemTime,
    pub src_addr: String,
    pub dest_addr: String,
    pub ua: String,
    pub count: u64,
}

impl PassThroughRecord {
    pub fn new(
        src_addr: impl Into<String>,
        dest_addr: impl Into<String>,
        ua: impl Into<String>,
    ) -> Self {
        Self {
            last_seen: SystemTime::now(),
            src_addr: src_addr.into(),
            dest_addr: dest_addr.into(),
            ua: ua.into(),
            count: 0,
        }
    }
}

/// `statistics.ConnectionRecord`.
#[derive(Debug, Clone)]
pub struct ConnectionRecord {
    /// `None` is Go's zero `time.Time`; `Add` replaces it with the current time.
    pub start_time: Option<SystemTime>,
    pub protocol: Protocol,
    pub src_addr: String,
    pub dest_addr: String,
}

impl ConnectionRecord {
    pub fn new(
        protocol: Protocol,
        src_addr: impl Into<String>,
        dest_addr: impl Into<String>,
    ) -> Self {
        Self {
            start_time: None,
            protocol,
            src_addr: src_addr.into(),
            dest_addr: dest_addr.into(),
        }
    }
}

fn connection_key(src_addr: &str, dest_addr: &str) -> String {
    format!("{src_addr}-{dest_addr}")
}

// ---------------------------------------------------------------------------
// Generic list plumbing
// ---------------------------------------------------------------------------

/// A record list: channel, map, dump file and the two intervals.
struct ListCore<T> {
    sender: SyncSender<T>,
    receiver: Mutex<Option<Receiver<T>>>,
    records: Mutex<HashMap<String, T>>,
    dump_file: PathBuf,
    started: AtomicBool,
}

impl<T> ListCore<T> {
    fn new(dump_file: impl Into<PathBuf>) -> Self {
        let (sender, receiver) = sync_channel(CHANNEL_CAPACITY);
        Self {
            sender,
            receiver: Mutex::new(Some(receiver)),
            records: Mutex::new(HashMap::new()),
            dump_file: dump_file.into(),
            started: AtomicBool::new(false),
        }
    }

    fn lock_records(&self) -> std::sync::MutexGuard<'_, HashMap<String, T>> {
        self.records
            .lock()
            .unwrap_or_else(|error| error.into_inner())
    }
}

/// Writes every dump line, logging (and continuing past) per-line errors like
/// the Go `fmt.Fprintf` loops in `rewrite.go`/`pass.go`/`conn.go`.
fn write_dump_lines<W: Write>(writer: &mut W, lines: &[String]) {
    for line in lines {
        if let Err(error) = writer.write_all(line.as_bytes()) {
            log::log_error(
                "Dump fmt.Fprintf",
                &[log::Attr::str("error", error.to_string())],
            );
        }
    }
}

fn write_dump(path: &Path, lines: &[String]) {
    let file = match File::create(path) {
        Ok(file) => file,
        Err(error) => {
            log::log_error("os.Create", &[log::Attr::str("error", error.to_string())]);
            return;
        }
    };
    let mut writer = BufWriter::new(file);
    write_dump_lines(&mut writer, lines);
    if let Err(error) = writer.flush() {
        log::log_error(
            "bufio.Writer.Flush",
            &[log::Attr::str("error", error.to_string())],
        );
    }
}

// ---------------------------------------------------------------------------
// RewriteRecordList
// ---------------------------------------------------------------------------

/// `statistics.RewriteRecordList`.
pub struct RewriteRecordList {
    core: ListCore<RewriteRecord>,
}

impl RewriteRecordList {
    pub fn new(dump_file: impl Into<PathBuf>) -> Self {
        Self {
            core: ListCore::new(dump_file),
        }
    }

    pub fn dump_file(&self) -> &Path {
        &self.core.dump_file
    }

    /// Starts the dump/cleanup loop once (`Run`).
    pub fn run(self: &Arc<Self>) {
        if self.core.started.swap(true, Ordering::SeqCst) {
            return;
        }
        let Some(receiver) = self.core.receiver.lock().unwrap().take() else {
            return;
        };
        let list = Arc::clone(self);
        thread::spawn(move || {
            let mut next_dump = Instant::now() + DUMP_INTERVAL;
            let mut next_cleanup = Instant::now() + CLEANUP_INTERVAL;
            loop {
                let wait = next_dump
                    .min(next_cleanup)
                    .saturating_duration_since(Instant::now());
                match receiver.recv_timeout(wait) {
                    Ok(record) => list.add(record),
                    Err(RecvTimeoutError::Timeout) => {}
                    Err(RecvTimeoutError::Disconnected) => break,
                }
                let now = Instant::now();
                if now >= next_dump {
                    list.dump();
                    next_dump = now + DUMP_INTERVAL;
                }
                if now >= next_cleanup {
                    list.cleanup();
                    next_cleanup = now + CLEANUP_INTERVAL;
                }
            }
        });
    }

    /// `RewriteRecordList.Add`.
    pub fn add(&self, record: RewriteRecord) {
        self.add_at(record, SystemTime::now());
    }

    /// [`Self::add`] with an explicit clock, for deterministic tests.
    pub fn add_at(&self, record: RewriteRecord, now: SystemTime) {
        let mut records = self.core.lock_records();
        if let Some(existing) = records.get_mut(&record.host) {
            existing.count += 1;
            existing.original_ua = record.original_ua;
            existing.mocked_ua = record.mocked_ua;
            existing.last_seen = now;
        } else {
            records.insert(
                record.host.clone(),
                RewriteRecord {
                    last_seen: now,
                    count: 1,
                    ..record
                },
            );
        }
    }

    /// `RewriteRecordList.Cleanup`.
    pub fn cleanup(&self) {
        self.cleanup_at(SystemTime::now());
    }

    /// [`Self::cleanup`] with an explicit clock.
    pub fn cleanup_at(&self, now: SystemTime) {
        let cutoff = now
            .checked_sub(CLEANUP_INTERVAL)
            .unwrap_or(SystemTime::UNIX_EPOCH);
        let mut records = self.core.lock_records();
        records.retain(|_, record| !record.last_seen.lt(&cutoff));
    }

    /// `RewriteRecordList.Dump`.
    pub fn dump(&self) {
        self.dump_at(SystemTime::now());
    }

    /// [`Self::dump`] with an explicit clock (the Go code only uses the clock for logging).
    pub fn dump_at(&self, _now: SystemTime) {
        let mut records: Vec<RewriteRecord> = self.core.lock_records().values().cloned().collect();
        records.sort_by_key(|record| std::cmp::Reverse(record.count));
        let lines: Vec<String> = records
            .iter()
            .map(|record| {
                format!(
                    "{} {} {}SEQSEQ{}\n",
                    record.host, record.count, record.original_ua, record.mocked_ua
                )
            })
            .collect();
        write_dump(&self.core.dump_file, &lines);
    }
}

// ---------------------------------------------------------------------------
// PassThroughRecordList
// ---------------------------------------------------------------------------

/// `statistics.PassThroughRecordList`.
pub struct PassThroughRecordList {
    core: ListCore<PassThroughRecord>,
}

impl PassThroughRecordList {
    pub fn new(dump_file: impl Into<PathBuf>) -> Self {
        Self {
            core: ListCore::new(dump_file),
        }
    }

    pub fn dump_file(&self) -> &Path {
        &self.core.dump_file
    }

    pub fn run(self: &Arc<Self>) {
        if self.core.started.swap(true, Ordering::SeqCst) {
            return;
        }
        let Some(receiver) = self.core.receiver.lock().unwrap().take() else {
            return;
        };
        let list = Arc::clone(self);
        thread::spawn(move || {
            let mut next_dump = Instant::now() + DUMP_INTERVAL;
            let mut next_cleanup = Instant::now() + CLEANUP_INTERVAL;
            loop {
                let wait = next_dump
                    .min(next_cleanup)
                    .saturating_duration_since(Instant::now());
                match receiver.recv_timeout(wait) {
                    Ok(record) => list.add(record),
                    Err(RecvTimeoutError::Timeout) => {}
                    Err(RecvTimeoutError::Disconnected) => break,
                }
                let now = Instant::now();
                if now >= next_dump {
                    list.dump();
                    next_dump = now + DUMP_INTERVAL;
                }
                if now >= next_cleanup {
                    list.cleanup();
                    next_cleanup = now + CLEANUP_INTERVAL;
                }
            }
        });
    }

    /// `PassThroughRecordList.Add`: ignores empty user agents and folds every
    /// `curl/...` version into `curl/*`.
    pub fn add(&self, record: PassThroughRecord) {
        self.add_at(record, SystemTime::now());
    }

    /// [`Self::add`] with an explicit clock, for deterministic tests.
    pub fn add_at(&self, mut record: PassThroughRecord, now: SystemTime) {
        if record.ua.is_empty() {
            return;
        }
        if record.ua.starts_with("curl/") {
            record.ua = "curl/*".to_string();
        }

        let mut records = self.core.lock_records();
        if let Some(existing) = records.get_mut(&record.ua) {
            existing.count += 1;
            existing.src_addr = record.src_addr;
            existing.dest_addr = record.dest_addr;
            existing.last_seen = now;
        } else {
            records.insert(
                record.ua.clone(),
                PassThroughRecord {
                    last_seen: now,
                    count: 1,
                    ..record
                },
            );
        }
    }

    pub fn cleanup(&self) {
        self.cleanup_at(SystemTime::now());
    }

    pub fn cleanup_at(&self, now: SystemTime) {
        let cutoff = now
            .checked_sub(CLEANUP_INTERVAL)
            .unwrap_or(SystemTime::UNIX_EPOCH);
        let mut records = self.core.lock_records();
        records.retain(|_, record| !record.last_seen.lt(&cutoff));
    }

    pub fn dump(&self) {
        self.dump_at(SystemTime::now());
    }

    pub fn dump_at(&self, _now: SystemTime) {
        let mut records: Vec<PassThroughRecord> =
            self.core.lock_records().values().cloned().collect();
        records.sort_by_key(|record| std::cmp::Reverse(record.count));
        let lines: Vec<String> = records
            .iter()
            .map(|record| {
                format!(
                    "{} {} {} {}\n",
                    record.src_addr, record.dest_addr, record.count, record.ua
                )
            })
            .collect();
        write_dump(&self.core.dump_file, &lines);
    }
}

// ---------------------------------------------------------------------------
// ConnectionRecordList
// ---------------------------------------------------------------------------

/// `statistics.ConnectionRecordList`.
///
/// Go has separate `chan *ConnectionRecord` add/remove queues with 100 slots
/// each (`conn.go`). The add queue is `ListCore`'s channel; removes use a
/// second channel so a burst of adds cannot consume removal capacity.
pub struct ConnectionRecordList {
    core: ListCore<ConnectionRecord>,
    remove_sender: SyncSender<ConnectionRecord>,
    remove_receiver: Mutex<Option<Receiver<ConnectionRecord>>>,
}

impl ConnectionRecordList {
    pub fn new(dump_file: impl Into<PathBuf>) -> Self {
        let (remove_sender, remove_receiver) = sync_channel(CHANNEL_CAPACITY);
        Self {
            core: ListCore::new(dump_file),
            remove_sender,
            remove_receiver: Mutex::new(Some(remove_receiver)),
        }
    }

    pub fn dump_file(&self) -> &Path {
        &self.core.dump_file
    }

    /// Queues an add through the add channel (`Recorder.AddRecord`).
    pub fn queue_add(&self, record: ConnectionRecord) {
        let _ = self.core.sender.try_send(record);
    }

    /// Queues a remove through the separate remove channel
    /// (`Recorder.RemoveRecord`).
    pub fn queue_remove(&self, record: ConnectionRecord) {
        let _ = self.remove_sender.try_send(record);
    }

    pub fn run(self: &Arc<Self>) {
        if self.core.started.swap(true, Ordering::SeqCst) {
            return;
        }
        let Some(add_receiver) = self.core.receiver.lock().unwrap().take() else {
            return;
        };
        let Some(remove_receiver) = self.remove_receiver.lock().unwrap().take() else {
            return;
        };

        let add_list = Arc::clone(self);
        thread::spawn(move || {
            let mut next_dump = Instant::now() + DUMP_INTERVAL;
            let mut next_cleanup = Instant::now() + CLEANUP_INTERVAL;
            loop {
                let wait = next_dump
                    .min(next_cleanup)
                    .saturating_duration_since(Instant::now());
                match add_receiver.recv_timeout(wait) {
                    Ok(record) => add_list.add(record),
                    Err(RecvTimeoutError::Timeout) => {}
                    Err(RecvTimeoutError::Disconnected) => break,
                }
                let now = Instant::now();
                if now >= next_dump {
                    add_list.dump();
                    next_dump = now + DUMP_INTERVAL;
                }
                if now >= next_cleanup {
                    add_list.cleanup();
                    next_cleanup = now + CLEANUP_INTERVAL;
                }
            }
        });

        // Removals take effect immediately; the add worker continues to own
        // dump/cleanup timing like Go's single select loop.
        let remove_list = Arc::clone(self);
        thread::spawn(move || {
            while let Ok(record) = remove_receiver.recv() {
                remove_list.remove(&record);
            }
        });
    }

    /// `ConnectionRecordList.Add`: one entry per source/destination pair; an
    /// existing entry keeps its start time and takes the new protocol.
    pub fn add(&self, record: ConnectionRecord) {
        self.add_at(record, SystemTime::now());
    }

    /// [`Self::add`] with an explicit clock, for deterministic tests.
    pub fn add_at(&self, record: ConnectionRecord, now: SystemTime) {
        let key = connection_key(&record.src_addr, &record.dest_addr);
        let mut records = self.core.lock_records();
        if let Some(existing) = records.get_mut(&key) {
            existing.protocol = record.protocol;
        } else {
            let start_time = record.start_time.unwrap_or(now);
            records.insert(
                key,
                ConnectionRecord {
                    start_time: Some(start_time),
                    ..record
                },
            );
        }
    }

    /// `ConnectionRecordList.Remove`.
    pub fn remove(&self, record: &ConnectionRecord) {
        let key = connection_key(&record.src_addr, &record.dest_addr);
        self.core.lock_records().remove(&key);
    }

    pub fn cleanup(&self) {
        self.cleanup_at(SystemTime::now());
    }

    pub fn cleanup_at(&self, now: SystemTime) {
        let cutoff = now
            .checked_sub(CLEANUP_INTERVAL)
            .unwrap_or(SystemTime::UNIX_EPOCH);
        let mut records = self.core.lock_records();
        records.retain(|_, record| {
            record
                .start_time
                .map(|start| start >= cutoff)
                .unwrap_or(false)
        });
    }

    pub fn dump(&self) {
        self.dump_at(SystemTime::now());
    }

    /// `ConnectionRecordList.Dump`: newest first, with the connection age in seconds.
    pub fn dump_at(&self, now: SystemTime) {
        let mut records: Vec<ConnectionRecord> =
            self.core.lock_records().values().cloned().collect();
        records.sort_by(|left, right| {
            right
                .start_time
                .unwrap_or(SystemTime::UNIX_EPOCH)
                .cmp(&left.start_time.unwrap_or(SystemTime::UNIX_EPOCH))
        });
        let lines: Vec<String> = records
            .iter()
            .map(|record| {
                let seconds = record
                    .start_time
                    .and_then(|start| now.duration_since(start).ok())
                    .map(|duration| duration.as_secs())
                    .unwrap_or(0);
                format!(
                    "{} {} {} {}\n",
                    record.protocol, record.src_addr, record.dest_addr, seconds
                )
            })
            .collect();
        write_dump(&self.core.dump_file, &lines);
    }
}

// ---------------------------------------------------------------------------
// Recorder
// ---------------------------------------------------------------------------

/// A record as `Recorder.AddRecord` receives it.
pub enum Record {
    Rewrite(RewriteRecord),
    PassThrough(PassThroughRecord),
    Connection(ConnectionRecord),
}

/// A record as `Recorder.RemoveRecord` receives it.
pub enum RemoveRecord {
    Connection(ConnectionRecord),
}

/// `statistics.Recorder`.
pub struct Recorder {
    pub rewrite_record_list: Arc<RewriteRecordList>,
    pub pass_through_record_list: Arc<PassThroughRecordList>,
    pub connection_record_list: Arc<ConnectionRecordList>,
    started: AtomicBool,
}

impl Default for Recorder {
    fn default() -> Self {
        Self::new()
    }
}

impl Recorder {
    pub fn new() -> Self {
        Self {
            rewrite_record_list: Arc::new(RewriteRecordList::new(log::get_stats_file_path(
                "rewrite_stats",
            ))),
            pass_through_record_list: Arc::new(PassThroughRecordList::new(
                log::get_stats_file_path("pass_stats"),
            )),
            connection_record_list: Arc::new(ConnectionRecordList::new(log::get_stats_file_path(
                "conn_stats",
            ))),
            started: AtomicBool::new(false),
        }
    }

    /// Starts the three dump/cleanup loops once (`Start`).
    pub fn start(&self) {
        if self.started.swap(true, Ordering::SeqCst) {
            return;
        }
        self.rewrite_record_list.run();
        self.pass_through_record_list.run();
        self.connection_record_list.run();
    }

    /// `Recorder.AddRecord`: a non-blocking send, dropped when the list is full.
    pub fn add_record(&self, record: Record) {
        match record {
            Record::Rewrite(record) => {
                let _ = self.rewrite_record_list.core.sender.try_send(record);
            }
            Record::PassThrough(record) => {
                let _ = self.pass_through_record_list.core.sender.try_send(record);
            }
            Record::Connection(record) => {
                self.connection_record_list.queue_add(record);
            }
        }
    }

    /// `Recorder.RemoveRecord`.
    pub fn remove_record(&self, record: RemoveRecord) {
        match record {
            RemoveRecord::Connection(record) => {
                self.connection_record_list.queue_remove(record);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{write_dump_lines, ConnectionRecord, ConnectionRecordList, CHANNEL_CAPACITY};
    use crate::sniff::Protocol;
    use std::io::{self, Write};

    struct FailFirstWrite {
        calls: usize,
        written: Vec<u8>,
    }

    impl Write for FailFirstWrite {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.calls += 1;
            if self.calls == 1 {
                Err(io::Error::other("first line failed"))
            } else {
                self.written.extend_from_slice(buf);
                Ok(buf.len())
            }
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn per_line_write_errors_do_not_stop_remaining_lines() {
        let mut writer = FailFirstWrite {
            calls: 0,
            written: Vec::new(),
        };
        let lines = vec!["first\n".to_string(), "second\n".to_string()];

        write_dump_lines(&mut writer, &lines);

        assert_eq!(writer.calls, 2, "every line must be attempted");
        assert_eq!(writer.written, b"second\n");
    }

    #[test]
    fn connection_add_and_remove_channels_have_independent_capacity() {
        let dir = tempfile::tempdir().expect("tempdir");
        let list = ConnectionRecordList::new(dir.path().join("conn_stats"));

        for index in 0..CHANNEL_CAPACITY {
            let record = ConnectionRecord::new(Protocol::Tcp, format!("10.0.0.{index}"), "dest:80");
            assert!(
                list.core.sender.try_send(record).is_ok(),
                "add slot {index} should be available"
            );
        }
        let record = ConnectionRecord::new(Protocol::Tcp, "10.0.1.1", "dest:80");
        assert!(
            list.core.sender.try_send(record).is_err(),
            "the add channel must drop after its 100 slots"
        );

        // A full add channel must not consume the remove channel's capacity.
        for index in 0..CHANNEL_CAPACITY {
            let record = ConnectionRecord::new(Protocol::Tcp, format!("10.0.2.{index}"), "dest:80");
            assert!(
                list.remove_sender.try_send(record).is_ok(),
                "remove slot {index} should be available"
            );
        }
        let record = ConnectionRecord::new(Protocol::Tcp, "10.0.3.1", "dest:80");
        assert!(
            list.remove_sender.try_send(record).is_err(),
            "the remove channel must drop after its 100 slots"
        );
    }
}
