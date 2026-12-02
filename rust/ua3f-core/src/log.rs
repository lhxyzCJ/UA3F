//! Port of `internal/log/`.
//!
//! The Go package configures `slog` with a multi-writer (stdout + rotating
//! file + broadcaster) and exposes address-scoped log helpers plus platform
//! log paths. The Rust port uses the `log` facade with a custom [`Logger`]
//! implementation that writes the same three sinks.
//!
//! Text lines follow Go's `slog.TextHandler`: keys and values are quoted with
//! `strconv.Quote` when needed, groups are flattened with dotted keys, and the
//! `time`/`level`/`msg` fields come first. Structured attributes can be logged
//! with [`log_with_attrs`] (the plain `log` macros only carry a message).

use std::collections::HashSet;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, OnceLock};

use chrono::{DateTime, FixedOffset, Local, NaiveDateTime, Utc};

use crate::config::Config;

/// Rotating log file limits, mirroring the Go `lumberjack.Logger` settings.
pub const MAX_SIZE_MB: u64 = 5;
pub const MAX_BACKUPS: usize = 5;
pub const MAX_AGE_DAYS: u64 = 7;

/// Go toolchain version the port is validated against (`runtime.Version()` in
/// the Go reference binary). Override at build time with `UA3F_GO_VERSION` if a
/// different Go release is used as the parity baseline.
pub const GO_TOOLCHAIN_VERSION: &str = match option_env!("UA3F_GO_VERSION") {
    Some(version) => version,
    None => "go1.25.4",
};

/// `lumberjack.backupTimeFormat`: `2006-01-02T15-04-05.000`.
const BACKUP_TIME_FORMAT: &str = "%Y-%m-%dT%H-%M-%S%.3f";

/// Subscriber channel capacity (Go: `make(chan []byte, 256)`).
const BROADCAST_CAPACITY: usize = 256;

// Log level stored as a number so `init` can update it on restart.
const LEVEL_ERROR: u8 = 1;
const LEVEL_WARN: u8 = 2;
const LEVEL_INFO: u8 = 3;
const LEVEL_DEBUG: u8 = 4;
const LEVEL_TRACE: u8 = 5;

static MAX_LEVEL: AtomicU8 = AtomicU8::new(LEVEL_INFO);
static BROADCASTER: OnceLock<Arc<Broadcaster>> = OnceLock::new();
static LOGGER: OnceLock<&'static Logger> = OnceLock::new();
static LOGGER_INSTALLED: OnceLock<()> = OnceLock::new();

fn level_to_u8(level: log::Level) -> u8 {
    match level {
        log::Level::Error => LEVEL_ERROR,
        log::Level::Warn => LEVEL_WARN,
        log::Level::Info => LEVEL_INFO,
        log::Level::Debug => LEVEL_DEBUG,
        log::Level::Trace => LEVEL_TRACE,
    }
}

fn level_filter(level: &str) -> (u8, log::LevelFilter) {
    match level.to_ascii_lowercase().as_str() {
        "debug" => (LEVEL_DEBUG, log::LevelFilter::Debug),
        "warn" => (LEVEL_WARN, log::LevelFilter::Warn),
        "error" => (LEVEL_ERROR, log::LevelFilter::Error),
        "trace" => (LEVEL_TRACE, log::LevelFilter::Trace),
        _ => (LEVEL_INFO, log::LevelFilter::Info),
    }
}

// ---------------------------------------------------------------------------
// Broadcaster (port of broadcaster.go)
// ---------------------------------------------------------------------------

/// Fans every log line out to all subscribers without ever blocking the
/// logger; slow subscribers simply miss lines.
pub struct Broadcaster {
    subscribers: Mutex<Vec<SyncSender<Vec<u8>>>>,
}

impl Default for Broadcaster {
    fn default() -> Self {
        Self::new()
    }
}

impl Broadcaster {
    pub fn new() -> Self {
        Self {
            subscribers: Mutex::new(Vec::new()),
        }
    }

    /// Writes one log line to every subscriber; mirrors `Broadcaster.Write`.
    pub fn write(&self, p: &[u8]) -> usize {
        let mut subscribers = match self.subscribers.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        subscribers.retain(|sender| match sender.try_send(p.to_vec()) {
            Ok(()) => true,
            // Subscriber is slow: drop this line, keep the subscriber.
            Err(TrySendError::Full(_)) => true,
            Err(TrySendError::Disconnected(_)) => false,
        });
        p.len()
    }

    /// Registers a subscriber; mirrors `Broadcaster.Subscribe` (256 buffered).
    pub fn subscribe(&self) -> Receiver<Vec<u8>> {
        let (sender, receiver) = std::sync::mpsc::sync_channel(BROADCAST_CAPACITY);
        let mut subscribers = match self.subscribers.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        subscribers.push(sender);
        receiver
    }
}

impl fmt::Debug for Broadcaster {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Broadcaster").finish_non_exhaustive()
    }
}

// ---------------------------------------------------------------------------
// Structured attributes and slog TextHandler formatting
// ---------------------------------------------------------------------------

/// One `slog` attribute value. Only the kinds the Go code emits are needed:
/// strings, booleans, integers and nested groups.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttrValue {
    Str(String),
    Bool(bool),
    I64(i64),
    U64(u64),
    Group(Vec<Attr>),
}

/// One structured log attribute (the Rust equivalent of `slog.Attr`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attr {
    pub key: String,
    pub value: AttrValue,
}

impl Attr {
    pub fn str(key: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            key: key.into(),
            value: AttrValue::Str(value.into()),
        }
    }

    pub fn bool(key: impl Into<String>, value: bool) -> Self {
        Self {
            key: key.into(),
            value: AttrValue::Bool(value),
        }
    }

    pub fn i64(key: impl Into<String>, value: i64) -> Self {
        Self {
            key: key.into(),
            value: AttrValue::I64(value),
        }
    }

    pub fn u64(key: impl Into<String>, value: u64) -> Self {
        Self {
            key: key.into(),
            value: AttrValue::U64(value),
        }
    }

    pub fn group(key: impl Into<String>, attrs: Vec<Attr>) -> Self {
        Self {
            key: key.into(),
            value: AttrValue::Group(attrs),
        }
    }
}

/// Renders a Go `slog.TextHandler` line (including the trailing newline).
///
/// This is public so tests and embedders can reproduce the exact format without
/// installing the global logger. `timestamp` is expected to be already formatted
/// as `2006-01-02 15:04:05`; `level` should be `INFO`, `WARN`, ... .
pub fn encode_text_line(timestamp: &str, level: &str, msg: &str, attrs: &[Attr]) -> String {
    let mut encoder = TextEncoder {
        out: String::new(),
        first: true,
    };
    encoder.pair("time", &AttrValue::Str(timestamp.to_string()));
    encoder.pair("level", &AttrValue::Str(level.to_string()));
    encoder.pair("msg", &AttrValue::Str(msg.to_string()));
    for attr in attrs {
        encoder.attr(attr, "");
    }
    encoder.out.push('\n');
    encoder.out
}

struct TextEncoder {
    out: String,
    first: bool,
}

impl TextEncoder {
    fn key(&mut self, key: &str) {
        if !self.first {
            self.out.push(' ');
        }
        self.first = false;
        append_string(&mut self.out, key);
    }

    fn pair(&mut self, key: &str, value: &AttrValue) {
        self.key(key);
        self.out.push('=');
        self.value(value);
    }

    fn value(&mut self, value: &AttrValue) {
        match value {
            AttrValue::Str(value) => append_string(&mut self.out, value),
            AttrValue::Bool(value) => {
                self.out.push_str(if *value { "true" } else { "false" });
            }
            AttrValue::I64(value) => {
                self.out.push_str(&value.to_string());
            }
            AttrValue::U64(value) => {
                self.out.push_str(&value.to_string());
            }
            // Groups are expanded by `attr`; a bare group has no textual value.
            AttrValue::Group(_) => {}
        }
    }

    fn attr(&mut self, attr: &Attr, prefix: &str) {
        match &attr.value {
            AttrValue::Group(children) => {
                if children.is_empty() {
                    return;
                }
                let nested = if attr.key.is_empty() {
                    prefix.to_string()
                } else if prefix.is_empty() {
                    attr.key.clone()
                } else {
                    format!("{prefix}.{}", attr.key)
                };
                for child in children {
                    self.attr(child, &nested);
                }
            }
            value => {
                let key = if prefix.is_empty() {
                    attr.key.clone()
                } else if attr.key.is_empty() {
                    prefix.to_string()
                } else {
                    format!("{prefix}.{}", attr.key)
                };
                self.pair(&key, value);
            }
        }
    }
}

/// Port of `slog.TextHandler`'s `needsQuoting`.
fn needs_quoting(s: &str) -> bool {
    if s.is_empty() {
        return true;
    }
    for c in s.chars() {
        if c == '\\' {
            // Go deliberately lets a lone backslash through unquoted; if the
            // string is quoted for another reason it is escaped below.
            continue;
        }
        if c == ' ' || c == '=' {
            return true;
        }
        if c.is_ascii() {
            let byte = c as u8;
            if byte < 0x20 || byte == 0x7f || byte == b'"' {
                return true;
            }
        } else if c == '\u{FFFD}' || c.is_whitespace() || !is_printable(c) {
            return true;
        }
    }
    false
}

/// Approximates Go's `unicode.IsPrint`: no control or formatting characters and
/// no non-ASCII whitespace. ASCII space is printable.
fn is_printable(c: char) -> bool {
    if c == ' ' {
        return true;
    }
    if c.is_whitespace() {
        return false;
    }
    if c.is_control() {
        return false;
    }
    !matches!(c,
        '\u{00ad}' // soft hyphen
        | '\u{061c}'
        | '\u{180e}'
        | '\u{200b}'..='\u{200f}'
        | '\u{202a}'..='\u{202e}'
        | '\u{2060}'..='\u{206f}'
        | '\u{feff}'
    )
}

/// Appends a value using `strconv.Quote` semantics when quoting is needed.
fn append_string(out: &mut String, s: &str) {
    if !needs_quoting(s) {
        out.push_str(s);
        return;
    }
    out.push('"');
    for c in s.chars() {
        match c {
            '"' | '\\' => {
                out.push('\\');
                out.push(c);
            }
            '\u{07}' => out.push_str("\\a"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{0b}' => out.push_str("\\v"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\x{:02x}", c as u32));
            }
            c if is_printable(c) => out.push(c),
            c if (c as u32) < 0x10000 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => {
                out.push_str(&format!("\\U{:08x}", c as u32));
            }
        }
    }
    out.push('"');
}

// ---------------------------------------------------------------------------
// Local time zone (port of LoadLocalLocation)
// ---------------------------------------------------------------------------

/// Where log timestamps come from, mirroring `LoadLocalLocation`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalLocation {
    /// `/etc/localtime` exists: use the system local time.
    SystemLocal,
    /// `/etc/TZ` says `CST-8`.
    Fixed(FixedOffset),
    /// `/etc/TZ` says `UTC`, or nothing usable was found.
    Utc,
}

/// Tries to detect the system local timezone the same way the Go daemon does.
pub fn load_local_location() -> LocalLocation {
    if Path::new("/etc/localtime").exists() {
        return LocalLocation::SystemLocal;
    }
    if let Ok(data) = fs::read_to_string("/etc/TZ") {
        let tz = data.trim();
        if tz.starts_with("CST-8") {
            if let Some(offset) = FixedOffset::east_opt(8 * 3600) {
                return LocalLocation::Fixed(offset);
            }
        }
        if tz.starts_with("UTC") {
            return LocalLocation::Utc;
        }
    }
    LocalLocation::Utc
}

fn now_string(location: LocalLocation) -> String {
    const FORMAT: &str = "%Y-%m-%d %H:%M:%S";
    match location {
        LocalLocation::SystemLocal => Local::now().format(FORMAT).to_string(),
        LocalLocation::Fixed(offset) => {
            Utc::now().with_timezone(&offset).format(FORMAT).to_string()
        }
        LocalLocation::Utc => Utc::now().format(FORMAT).to_string(),
    }
}

// ---------------------------------------------------------------------------
// Rotating log file (port of lumberjack's naming and retention)
// ---------------------------------------------------------------------------

/// Size-based rotating file writer mirroring `lumberjack.Logger` as configured
/// by the Go `SetLogConf`: 5 MB files, 5 timestamped backups, 7 days, gzip.
///
/// Backups are named `ua3f-YYYY-MM-DDTHH-MM-SS.mmm.log[.gz]` in local time
/// (the `lumberjack` `LocalTime: true` setting). The retention mill runs when
/// the file is opened and after each rotation, so backups left by a previous
/// process are pruned/compressed too.
pub struct RollingFile {
    path: PathBuf,
    file: File,
    size: u64,
    max_size: u64,
    max_backups: usize,
    max_age_days: u64,
    compress: bool,
    /// `lumberjack` uses `size+writeLen >= max` for the first write after
    /// opening an existing file and `>` for later writes.
    first_write: bool,
}

impl RollingFile {
    /// Creates the log directory and opens the log file in append mode.
    pub fn new(
        path: impl Into<PathBuf>,
        max_size: u64,
        max_backups: usize,
        max_age_days: u64,
        compress: bool,
    ) -> io::Result<Self> {
        let path = path.into();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let file = open_append(&path, 0o600)?;
        let size = file.metadata()?.len();
        let rolling = Self {
            path,
            file,
            size,
            max_size,
            max_backups,
            max_age_days,
            compress,
            first_write: true,
        };
        // lumberjack runs its cleanup/compression mill when it opens a file.
        rolling.mill();
        Ok(rolling)
    }

    /// Opens the default UA3F log file with the Go limits.
    pub fn default_ua3f() -> io::Result<Self> {
        Self::new(
            get_log_file_path(),
            MAX_SIZE_MB * 1024 * 1024,
            MAX_BACKUPS,
            MAX_AGE_DAYS,
            true,
        )
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Flushes buffered bytes to the OS.
    pub fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }

    /// Appends `buf`, rotating first when it would exceed `max_size`.
    ///
    /// A single write larger than `max_size` is rejected, matching lumberjack
    /// (which returns `write length %d exceeds maximum file size %d`).
    pub fn write_all(&mut self, buf: &[u8]) -> io::Result<()> {
        let write_len = buf.len() as u64;
        if self.max_size > 0 && write_len > self.max_size {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "write length {write_len} exceeds maximum file size {}",
                    self.max_size
                ),
            ));
        }

        if self.max_size > 0 {
            let exceeds = if self.first_write {
                self.size + write_len >= self.max_size
            } else {
                self.size + write_len > self.max_size
            };
            if exceeds {
                self.rotate()?;
            }
        }

        self.file.write_all(buf)?;
        self.size += write_len;
        self.first_write = false;
        Ok(())
    }

    fn rotate(&mut self) -> io::Result<()> {
        self.file.flush()?;
        let mode = file_mode(&self.path).unwrap_or(0o600);
        let backup = backup_name(&self.path, Local::now());
        match fs::rename(&self.path, &backup) {
            Ok(()) => {}
            // lumberjack tolerates a log file that disappeared from under it.
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }

        self.file = open_truncated(&self.path, mode)?;
        self.size = 0;
        self.first_write = false;
        self.mill();
        Ok(())
    }

    /// Compresses and prunes all timestamped backups (`lumberjack`'s mill).
    fn mill(&self) {
        if self.max_backups == 0 && self.max_age_days == 0 && !self.compress {
            return;
        }

        let mut files = self.scan_backups();

        if self.max_backups > 0 {
            let mut preserved: HashSet<String> = HashSet::new();
            let mut remaining = Vec::new();
            for file in files {
                // Count a compressed backup and its uncompressed sibling once.
                preserved.insert(backup_base_name(&file.name).to_string());
                if preserved.len() > self.max_backups {
                    let _ = fs::remove_file(&file.path);
                } else {
                    remaining.push(file);
                }
            }
            files = remaining;
        }

        if self.max_age_days > 0 {
            let cutoff =
                Utc::now() - chrono::Duration::seconds((self.max_age_days * 24 * 3600) as i64);
            files.retain(|file| {
                if file.timestamp < cutoff {
                    let _ = fs::remove_file(&file.path);
                    false
                } else {
                    true
                }
            });
        }

        if self.compress {
            for file in &files {
                if !file.compressed {
                    let _ = compress_file(&file.path);
                }
            }
        }
    }

    /// Lists backups in the log directory, newest first, like lumberjack's
    /// `oldLogFiles`.
    fn scan_backups(&self) -> Vec<BackupFile> {
        let dir = self
            .path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let filename = self
            .path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default();
        let ext = go_filepath_ext(&filename).to_string();
        let prefix = format!("{}-", &filename[..filename.len() - ext.len()]);
        let gzip_ext = format!("{ext}.gz");

        let mut backups = Vec::new();
        let Ok(entries) = fs::read_dir(dir) else {
            return backups;
        };
        for entry in entries.flatten() {
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            if !file_type.is_file() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            if let Some(timestamp) = backup_timestamp(&name, &prefix, &ext) {
                backups.push(BackupFile {
                    path: entry.path(),
                    name,
                    timestamp,
                    compressed: false,
                });
            } else if let Some(timestamp) = backup_timestamp(&name, &prefix, &gzip_ext) {
                backups.push(BackupFile {
                    path: entry.path(),
                    name,
                    timestamp,
                    compressed: true,
                });
            }
        }
        backups.sort_by_key(|backup| std::cmp::Reverse(backup.timestamp));
        backups
    }
}

struct BackupFile {
    path: PathBuf,
    name: String,
    timestamp: DateTime<Utc>,
    compressed: bool,
}

/// Opens an existing file for append, creating it with mode `0600` when new.
/// An existing file keeps its mode, like lumberjack's `openExistingOrNew`.
fn open_append(path: &Path, mode: u32) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(mode);
    }
    #[cfg(not(unix))]
    let _ = mode;
    options.open(path)
}

/// Creates/truncates a log file with the requested mode (lumberjack's
/// `openNew`).
fn open_truncated(path: &Path, mode: u32) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(mode);
    }
    #[cfg(not(unix))]
    let _ = mode;
    options.open(path)
}

#[cfg(unix)]
fn file_mode(path: &Path) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path)
        .ok()
        .map(|metadata| metadata.permissions().mode() & 0o7777)
}

#[cfg(not(unix))]
fn file_mode(_path: &Path) -> Option<u32> {
    None
}

/// Go `filepath.Ext` (the extension includes the final dot, even for dotfiles).
fn go_filepath_ext(filename: &str) -> &str {
    match filename.rfind('.') {
        Some(index) => &filename[index..],
        None => "",
    }
}

/// Builds `prefix-YYYY-MM-DDTHH-MM-SS.mmm.ext` in local time.
fn backup_name(path: &Path, now: DateTime<Local>) -> PathBuf {
    let filename = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    let ext = go_filepath_ext(&filename);
    let stem = &filename[..filename.len() - ext.len()];
    let timestamp = now.format(BACKUP_TIME_FORMAT);
    path.with_file_name(format!("{stem}-{timestamp}{ext}"))
}

/// Parses the timestamp embedded between `prefix` and `ext`, like
/// lumberjack's `timeFromName`. Go's `time.Parse` treats the zone-less layout
/// as UTC, so the parsed value is kept as UTC for retention comparisons.
fn backup_timestamp(name: &str, prefix: &str, ext: &str) -> Option<DateTime<Utc>> {
    if !name.starts_with(prefix) || !name.ends_with(ext) {
        return None;
    }
    if name.len() < prefix.len() + ext.len() {
        return None;
    }
    let timestamp = &name[prefix.len()..name.len() - ext.len()];
    NaiveDateTime::parse_from_str(timestamp, BACKUP_TIME_FORMAT)
        .ok()
        .map(|timestamp| timestamp.and_utc())
}

/// Strips lumberjack's `.gz` suffix so a compressed and an uncompressed copy
/// of the same backup count as one entry for `MaxBackups`.
fn backup_base_name(name: &str) -> &str {
    name.strip_suffix(".gz").unwrap_or(name)
}

fn compress_file(path: &Path) -> io::Result<()> {
    let data = fs::read(path)?;
    let mode = file_mode(path).unwrap_or(0o600);
    let mut gzip_path = path.as_os_str().to_os_string();
    gzip_path.push(".gz");
    let gzip_path = PathBuf::from(gzip_path);

    let file = open_truncated(&gzip_path, mode)?;
    let mut encoder = flate2::write::GzEncoder::new(file, flate2::Compression::default());
    if let Err(error) = encoder.write_all(&data) {
        let _ = fs::remove_file(&gzip_path);
        return Err(error);
    }
    if let Err(error) = encoder.finish() {
        let _ = fs::remove_file(&gzip_path);
        return Err(error);
    }
    fs::remove_file(path)
}

// ---------------------------------------------------------------------------
// Logger
// ---------------------------------------------------------------------------

struct Logger {
    broadcaster: Arc<Broadcaster>,
    file: Mutex<Option<RollingFile>>,
    location: LocalLocation,
}

impl Logger {
    fn emit(&self, level: log::Level, msg: &str, attrs: &[Attr]) {
        if level_to_u8(level) > MAX_LEVEL.load(Ordering::Relaxed) {
            return;
        }
        let line = encode_text_line(&now_string(self.location), level.as_str(), msg, attrs);

        let mut stdout = io::stdout();
        let _ = stdout.write_all(line.as_bytes());
        let _ = stdout.flush();

        if let Ok(mut guard) = self.file.lock() {
            if let Some(file) = guard.as_mut() {
                let _ = file.write_all(line.as_bytes());
            }
        }

        self.broadcaster.write(line.as_bytes());
    }
}

impl log::Log for Logger {
    fn enabled(&self, metadata: &log::Metadata<'_>) -> bool {
        level_to_u8(metadata.level()) <= MAX_LEVEL.load(Ordering::Relaxed)
    }

    fn log(&self, record: &log::Record<'_>) {
        if !self.enabled(record.metadata()) {
            return;
        }
        // The `log` facade has no structured fields: the rendered message is
        // the `msg` value. Use `log_with_attrs` for slog-style attributes.
        self.emit(record.level(), &record.args().to_string(), &[]);
    }

    fn flush(&self) {
        let _ = io::stdout().flush();
        if let Ok(mut guard) = self.file.lock() {
            if let Some(file) = guard.as_mut() {
                let _ = file.flush();
            }
        }
    }
}

/// Configures the global logger, mirroring `SetLogConf`.
///
/// Safe to call again on restart: the broadcaster is kept and only the level
/// changes.
pub fn set_log_conf(level: &str) -> Arc<Broadcaster> {
    let (level_number, filter) = level_filter(level);
    MAX_LEVEL.store(level_number, Ordering::Relaxed);

    let broadcaster = BROADCASTER
        .get_or_init(|| Arc::new(Broadcaster::new()))
        .clone();

    if LOGGER_INSTALLED.get().is_none() {
        let file = RollingFile::default_ua3f().ok();
        let logger: &'static Logger = Box::leak(Box::new(Logger {
            broadcaster: broadcaster.clone(),
            file: Mutex::new(file),
            location: load_local_location(),
        }));
        let _ = LOGGER.set(logger);
        let _ = log::set_logger(logger);
        let _ = LOGGER_INSTALLED.set(());
    }

    log::set_max_level(filter);
    broadcaster
}

/// Returns the global broadcaster, initializing the logger at `info` if needed.
pub fn broadcaster() -> Arc<Broadcaster> {
    set_log_conf("info")
}

/// Logs a message with structured attributes, formatted like Go's
/// `slog.TextHandler`.
pub fn log_with_attrs(level: log::Level, msg: &str, attrs: &[Attr]) {
    if let Some(logger) = LOGGER.get() {
        logger.emit(level, msg, attrs);
    } else {
        // No UA3F logger yet; still honour a logger installed elsewhere.
        log::log!(level, "{}", msg);
    }
}

pub fn log_debug(msg: &str, attrs: &[Attr]) {
    log_with_attrs(log::Level::Debug, msg, attrs);
}

pub fn log_info(msg: &str, attrs: &[Attr]) {
    log_with_attrs(log::Level::Info, msg, attrs);
}

pub fn log_warn(msg: &str, attrs: &[Attr]) {
    log_with_attrs(log::Level::Warn, msg, attrs);
}

pub fn log_error(msg: &str, attrs: &[Attr]) {
    log_with_attrs(log::Level::Error, msg, attrs);
}

// ---------------------------------------------------------------------------
// Startup header
// ---------------------------------------------------------------------------

/// The curated `config.LogValue()` field set from the Go implementation.
///
/// CA material (`ca-p12`, `ca-p12-base64`, `ca-passphrase`), rules, the API
/// listen address and API credentials are deliberately absent, exactly like
/// Go's `Config.LogValue`.
pub fn config_log_attrs(cfg: &Config) -> Vec<Attr> {
    vec![
        Attr::str("Log Level", &cfg.log_level),
        Attr::str("Server Mode", cfg.server_mode.as_str()),
        Attr::str("Bind Address", &cfg.bind_address),
        Attr::str("Rewrite Mode", cfg.rewrite_mode.as_str()),
        Attr::str("User-Agent", &cfg.user_agent),
        Attr::str("User-Agent Regex", &cfg.user_agent_regex),
        Attr::bool("User-Agent Partial Replace", cfg.user_agent_partial_replace),
        Attr::bool("Include LAN Routes", cfg.include_lan_routes),
        Attr::bool("Set TTL", cfg.ttl),
        Attr::bool("Set IP ID", cfg.ipid),
        Attr::bool("Delete TCP Timestamp", cfg.tcp_timestamp),
        Attr::bool("Set TCP Initial Window", cfg.tcp_initial_window),
        Attr::bool("BPF Offload", cfg.bpf_offload),
        Attr::group(
            "L3 Rewrite",
            vec![
                Attr::bool("Set TTL", cfg.l3_rewrite.ttl),
                Attr::u64("TTL Value", u64::from(cfg.l3_rewrite.ttl_value)),
                Attr::bool("Set IP ID", cfg.l3_rewrite.ipid),
                Attr::bool("Delete TCP Timestamp", cfg.l3_rewrite.tcpts),
                Attr::bool("Set TCP Initial Window", cfg.l3_rewrite.tcpwin),
            ],
        ),
        Attr::group(
            "Desync",
            vec![
                Attr::bool("Reorder", cfg.desync.reorder),
                Attr::u64("Reorder Bytes", u64::from(cfg.desync.reorder_bytes)),
                Attr::u64("Reorder Packets", u64::from(cfg.desync.reorder_packets)),
                Attr::bool("Inject", cfg.desync.inject),
                Attr::u64("Inject TTL", u64::from(cfg.desync.inject_ttl)),
            ],
        ),
        Attr::group(
            "MitM",
            vec![
                Attr::bool("Enabled", cfg.mitm.enabled),
                Attr::str("Hostname", &cfg.mitm.hostname),
                Attr::bool("Insecure Skip Verify", cfg.mitm.insecure_skip_verify),
            ],
        ),
    ]
}

/// Logs the startup header (`LogHeader`).
pub fn log_header(version: &str, cfg: &Config) {
    let mut attrs = Vec::with_capacity(1 + 24);
    attrs.push(Attr::str("version", version));
    attrs.extend(config_log_attrs(cfg));
    log_info("UA3F: Advanced HTTP Header Rewriting Tool", &attrs);

    let os_attrs = get_os_info()
        .into_iter()
        .map(|(key, value)| Attr::str(key, value))
        .collect::<Vec<_>>();
    log_info("OS Info", &os_attrs);
    log_info(
        "Log file",
        &[Attr::str("path", get_log_file_path().display().to_string())],
    );
}

pub fn log_debug_with_addr(src: &str, dest: &str, msg: &str) {
    log_debug(msg, &[Attr::str("src", src), Attr::str("dest", dest)]);
}

pub fn log_info_with_addr(src: &str, dest: &str, msg: &str) {
    log_info(msg, &[Attr::str("src", src), Attr::str("dest", dest)]);
}

pub fn log_warn_with_addr(src: &str, dest: &str, msg: &str) {
    log_warn(msg, &[Attr::str("src", src), Attr::str("dest", dest)]);
}

pub fn log_error_with_addr(src: &str, dest: &str, msg: &str) {
    log_error(msg, &[Attr::str("src", src), Attr::str("dest", dest)]);
}

// ---------------------------------------------------------------------------
// Platform paths (port of path.go, in the `ua3f-paths` crate)
// ---------------------------------------------------------------------------

pub use ua3f_paths::{
    filepath_join, get_log_dir, get_log_file_path, get_stats_file_path, LINUX_LOG_DIR,
    LOG_FILE_NAME,
};

// ---------------------------------------------------------------------------
// OS info (port of os_unix.go)
// ---------------------------------------------------------------------------

/// Maps Rust's target architecture names to Go's `runtime.GOARCH` values.
pub fn go_arch() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "x86" => "386",
        "aarch64" => "arm64",
        "arm" => "arm",
        "powerpc64" => "ppc64",
        "powerpc64le" => "ppc64le",
        other => other,
    }
}

/// Maps Rust's target OS names to Go's `runtime.GOOS` values.
pub fn go_os() -> &'static str {
    match std::env::consts::OS {
        "macos" => "darwin",
        other => other,
    }
}

#[cfg(unix)]
fn uname_field(field: &[libc::c_char]) -> String {
    if field.is_empty() {
        return String::new();
    }
    let cstr = unsafe { std::ffi::CStr::from_ptr(field.as_ptr()) };
    cstr.to_string_lossy().trim().to_string()
}

/// Collects OS details for the startup log, mirroring `GetOSInfo`.
pub fn get_os_info() -> Vec<(String, String)> {
    let mut attrs = Vec::new();
    attrs.push(("GOOS".to_string(), go_os().to_string()));
    attrs.push(("GOARCH".to_string(), go_arch().to_string()));
    attrs.push(("Go Version".to_string(), GO_TOOLCHAIN_VERSION.to_string()));

    let mut hostname = [0u8; 256];
    let hostname_ok = unsafe {
        libc::gethostname(
            hostname.as_mut_ptr() as *mut libc::c_char,
            hostname.len() as libc::size_t,
        ) == 0
    };
    if hostname_ok {
        let end = hostname
            .iter()
            .position(|byte| *byte == 0)
            .unwrap_or(hostname.len());
        let name = String::from_utf8_lossy(&hostname[..end]).to_string();
        if !name.is_empty() {
            attrs.push(("hostname".to_string(), name));
        }
    }

    #[cfg(unix)]
    {
        let mut uts: libc::utsname = unsafe { std::mem::zeroed() };
        if unsafe { libc::uname(&mut uts) } == 0 {
            attrs.push(("sysname".to_string(), uname_field(&uts.sysname)));
            attrs.push(("nodename".to_string(), uname_field(&uts.nodename)));
            attrs.push(("release".to_string(), uname_field(&uts.release)));
            attrs.push(("version".to_string(), uname_field(&uts.version)));
            attrs.push(("machine".to_string(), uname_field(&uts.machine)));
        } else {
            attrs.push(("info".to_string(), "unknown OS details".to_string()));
        }
    }
    #[cfg(not(unix))]
    attrs.push(("info".to_string(), "unknown OS details".to_string()));

    attrs
}
