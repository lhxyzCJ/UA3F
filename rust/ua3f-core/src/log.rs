//! Port of `internal/log/`.
//!
//! The Go package configures `slog` with a multi-writer (stdout + rotating
//! file + broadcaster) and exposes address-scoped log helpers plus platform
//! log paths. The Rust port uses the `log` facade with a custom [`Logger`]
//! implementation that writes the same three sinks.

use std::ffi::CStr;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime};

use chrono::FixedOffset;

use crate::config::Config;

/// Linux log directory (mirrors `determineLogDir`).
pub const LINUX_LOG_DIR: &str = "/var/log/ua3f";
/// Main log file name.
pub const LOG_FILE_NAME: &str = "ua3f.log";

/// Rotating log file limits, mirroring the Go `lumberjack.Logger` settings.
pub const MAX_SIZE_MB: u64 = 5;
pub const MAX_BACKUPS: usize = 5;
pub const MAX_AGE_DAYS: u64 = 7;

/// Subscriber channel capacity (Go: `make(chan []byte, 256)`).
const BROADCAST_CAPACITY: usize = 256;

// Log level stored as a number so `init` can update it on restart.
const LEVEL_ERROR: u8 = 1;
const LEVEL_WARN: u8 = 2;
const LEVEL_INFO: u8 = 3;
const LEVEL_DEBUG: u8 = 4;
const LEVEL_TRACE: u8 = 5;

static MAX_LEVEL: AtomicU8 = AtomicU8::new(LEVEL_INFO);
static LOG_DIR: OnceLock<String> = OnceLock::new();
static BROADCASTER: OnceLock<Arc<Broadcaster>> = OnceLock::new();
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
        LocalLocation::SystemLocal => chrono::Local::now().format(FORMAT).to_string(),
        LocalLocation::Fixed(offset) => chrono::Utc::now()
            .with_timezone(&offset)
            .format(FORMAT)
            .to_string(),
        LocalLocation::Utc => chrono::Utc::now().format(FORMAT).to_string(),
    }
}

// ---------------------------------------------------------------------------
// Rotating log file (port of the lumberjack.Logger settings)
// ---------------------------------------------------------------------------

/// Size-based rotating file writer (5 MB, 5 backups, 7 days, gzip), matching
/// the Go `lumberjack.Logger` configuration in `SetLogConf`.
pub struct RollingFile {
    path: PathBuf,
    file: File,
    size: u64,
    max_size: u64,
    max_backups: usize,
    max_age_days: u64,
    compress: bool,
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
            fs::create_dir_all(parent)?;
        }
        let file = OpenOptions::new().create(true).append(true).open(&path)?;
        let size = file.metadata()?.len();
        Ok(Self {
            path,
            file,
            size,
            max_size,
            max_backups,
            max_age_days,
            compress,
        })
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
    pub fn write_all(&mut self, buf: &[u8]) -> io::Result<()> {
        if self.max_size > 0 && self.size > 0 && self.size + buf.len() as u64 > self.max_size {
            self.rotate()?;
        }
        self.file.write_all(buf)?;
        self.size += buf.len() as u64;
        Ok(())
    }

    fn backup_path(&self, index: usize) -> PathBuf {
        let mut name = self
            .path
            .file_name()
            .map(|name| name.to_os_string())
            .unwrap_or_default();
        name.push(format!(".{index}"));
        self.path.with_file_name(name)
    }

    fn gzip_path(&self, index: usize) -> PathBuf {
        let mut name = self.backup_path(index).into_os_string();
        name.push(".gz");
        PathBuf::from(name)
    }

    fn rotate(&mut self) -> io::Result<()> {
        self.file.flush()?;

        // Shift `.1` -> `.2`, `.2` -> `.3`, ... keeping at most `max_backups`.
        for index in (1..self.max_backups).rev() {
            let _ = fs::rename(self.backup_path(index), self.backup_path(index + 1));
            let _ = fs::rename(self.gzip_path(index), self.gzip_path(index + 1));
        }

        let backup = self.backup_path(1);
        let _ = fs::remove_file(&backup);
        let _ = fs::remove_file(self.gzip_path(1));
        fs::rename(&self.path, &backup)?;

        if self.compress {
            compress_file(&backup)?;
        }

        self.file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        self.size = 0;
        self.prune();
        Ok(())
    }

    fn prune(&self) {
        if self.max_age_days == 0 {
            return;
        }
        let max_age = Duration::from_secs(self.max_age_days * 24 * 3600);
        let now = SystemTime::now();
        for index in 1..=self.max_backups.max(1) {
            for path in [self.backup_path(index), self.gzip_path(index)] {
                if let Ok(metadata) = fs::metadata(&path) {
                    if let Ok(modified) = metadata.modified() {
                        if now.duration_since(modified).unwrap_or_default() > max_age {
                            let _ = fs::remove_file(&path);
                        }
                    }
                }
            }
        }
    }
}

fn compress_file(path: &Path) -> io::Result<()> {
    let data = fs::read(path)?;
    let mut encoder =
        flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(&data)?;
    let compressed = encoder.finish()?;
    let mut gzip_path = path.as_os_str().to_os_string();
    gzip_path.push(".gz");
    fs::write(PathBuf::from(gzip_path), compressed)?;
    fs::remove_file(path)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Logger
// ---------------------------------------------------------------------------

struct Logger {
    broadcaster: Arc<Broadcaster>,
    file: Mutex<Option<RollingFile>>,
    location: LocalLocation,
}

impl log::Log for Logger {
    fn enabled(&self, metadata: &log::Metadata<'_>) -> bool {
        level_to_u8(metadata.level()) <= MAX_LEVEL.load(Ordering::Relaxed)
    }

    fn log(&self, record: &log::Record<'_>) {
        if !self.enabled(record.metadata()) {
            return;
        }
        let line = format!(
            "time={} level={} msg={}\n",
            now_string(self.location),
            record.level(),
            record.args()
        );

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
        let logger = Logger {
            broadcaster: broadcaster.clone(),
            file: Mutex::new(file),
            location: load_local_location(),
        };
        let _ = log::set_boxed_logger(Box::new(logger));
        let _ = LOGGER_INSTALLED.set(());
    }

    log::set_max_level(filter);
    broadcaster
}

/// Returns the global broadcaster, initializing the logger at `info` if needed.
pub fn broadcaster() -> Arc<Broadcaster> {
    set_log_conf("info")
}

/// Logs the startup header (`LogHeader`).
pub fn log_header(version: &str, cfg: &Config) {
    log::info!(
        "UA3F: Advanced HTTP Header Rewriting Tool version={} cfg={:?}",
        version,
        cfg
    );
    let info = get_os_info();
    let rendered = info
        .iter()
        .map(|(key, value)| format!("{key}={value}"))
        .collect::<Vec<_>>()
        .join(" ");
    log::info!("OS Info {}", rendered);
    log::info!("Log file path={}", get_log_file_path().display());
}

pub fn log_debug_with_addr(src: &str, dest: &str, msg: &str) {
    log::debug!("{} src={} dest={}", msg, src, dest);
}

pub fn log_info_with_addr(src: &str, dest: &str, msg: &str) {
    log::info!("{} src={} dest={}", msg, src, dest);
}

pub fn log_warn_with_addr(src: &str, dest: &str, msg: &str) {
    log::warn!("{} src={} dest={}", msg, src, dest);
}

pub fn log_error_with_addr(src: &str, dest: &str, msg: &str) {
    log::error!("{} src={} dest={}", msg, src, dest);
}

// ---------------------------------------------------------------------------
// Platform paths (port of path.go)
// ---------------------------------------------------------------------------

/// Returns the platform-specific UA3F log directory, creating it if needed.
pub fn get_log_dir() -> &'static str {
    LOG_DIR.get_or_init(determine_log_dir).as_str()
}

fn determine_log_dir() -> String {
    // Linux: prefer /var/log/ua3f when it is writable.
    if Path::new(LINUX_LOG_DIR).is_dir() || fs::create_dir_all(LINUX_LOG_DIR).is_ok() {
        let test_file = Path::new(LINUX_LOG_DIR).join(".write_test");
        if fs::write(&test_file, b"").is_ok() {
            let _ = fs::remove_file(&test_file);
            return LINUX_LOG_DIR.to_string();
        }
    }
    user_log_dir()
}

fn user_log_dir() -> String {
    if let Some(home) = std::env::var_os("HOME") {
        let dir = Path::new(&home).join(".ua3f");
        if fs::create_dir_all(&dir).is_ok() {
            return dir.to_string_lossy().into_owned();
        }
    }
    std::env::temp_dir().join("ua3f").to_string_lossy().into_owned()
}

/// Full path of the main log file.
pub fn get_log_file_path() -> PathBuf {
    Path::new(get_log_dir()).join(LOG_FILE_NAME)
}

/// Full path of a named stats file inside the log directory.
pub fn get_stats_file_path(name: &str) -> PathBuf {
    Path::new(get_log_dir()).join(name)
}

// ---------------------------------------------------------------------------
// OS info (port of os_unix.go)
// ---------------------------------------------------------------------------

fn uname_field(field: &[libc::c_char]) -> String {
    if field.is_empty() {
        return String::new();
    }
    let cstr = unsafe { CStr::from_ptr(field.as_ptr()) };
    cstr.to_string_lossy().trim().to_string()
}

/// Collects OS details for the startup log, mirroring `GetOSInfo`.
pub fn get_os_info() -> Vec<(String, String)> {
    let mut attrs = Vec::new();
    attrs.push(("GOOS".to_string(), std::env::consts::OS.to_string()));
    attrs.push(("GOARCH".to_string(), std::env::consts::ARCH.to_string()));
    attrs.push((
        "Version".to_string(),
        option_env!("CARGO_PKG_VERSION")
            .unwrap_or("unknown")
            .to_string(),
    ));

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
    attrs
}
