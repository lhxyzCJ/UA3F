//! Port of `internal/common/connlink.go`: a client/server TCP connection pair
//! with sniff coordination and Linux socket cookies.

use std::fmt;
use std::io;
use std::os::fd::AsRawFd;
use std::sync::Arc;

use tokio::net::TcpStream;
use tokio::sync::watch;

use crate::sniff::Protocol;

/// Linux `SO_COOKIE` socket option (uapi/asm-generic/socket.h).
const SO_COOKIE: libc::c_int = 57;

fn shutdown_read(stream: &TcpStream) -> io::Result<()> {
    let rc = unsafe { libc::shutdown(stream.as_raw_fd(), libc::SHUT_RD) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn shutdown_write(stream: &TcpStream) -> io::Result<()> {
    let rc = unsafe { libc::shutdown(stream.as_raw_fd(), libc::SHUT_WR) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn socket_cookie(stream: &TcpStream) -> io::Result<u64> {
    let mut cookie: u64 = 0;
    let mut length = std::mem::size_of::<u64>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            SO_COOKIE,
            &mut cookie as *mut u64 as *mut libc::c_void,
            &mut length,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    if length as usize != std::mem::size_of::<u64>() {
        return Err(io::Error::from_raw_os_error(libc::EINVAL));
    }
    Ok(cookie)
}

/// A sink for bytes written to one side of a connection.
///
/// The Go code writes redirect responses straight to the client `net.Conn`.
/// The Rust port keeps the byte sink separate from the socket so the rule
/// actions stay synchronous; servers wire a socket-backed writer in.
pub trait ConnWriter: Send + Sync {
    fn write(&self, bytes: &[u8]) -> io::Result<()>;
}

/// A [`ConnWriter`] for a blocking stream behind a mutex (tests and servers).
impl<W: std::io::Write + Send> ConnWriter for std::sync::Mutex<W> {
    fn write(&self, bytes: &[u8]) -> io::Result<()> {
        self.lock()
            .unwrap_or_else(|error| error.into_inner())
            .write_all(bytes)
    }
}

/// A pair of TCP connections (`common.ConnLink`).
pub struct ConnLink {
    pub l_conn: Option<TcpStream>,
    pub r_conn: Option<TcpStream>,

    sniff_tx: Option<watch::Sender<bool>>,
    sniff_rx: Option<watch::Receiver<bool>>,

    pub protocol: Protocol,

    pub l_addr: String,
    pub r_addr: String,

    /// Client-side byte sink (redirect responses).
    pub l_writer: Option<Arc<dyn ConnWriter>>,
    /// Server-side byte sink.
    pub r_writer: Option<Arc<dyn ConnWriter>>,

    l_cookie: u64,
    r_cookie: u64,

    pub skipped: bool,
    /// Whether this link was offloaded to the BPF sockmap.
    pub offloaded: bool,
}

impl Default for ConnLink {
    fn default() -> Self {
        Self::new()
    }
}

impl ConnLink {
    pub fn new() -> Self {
        Self {
            l_conn: None,
            r_conn: None,
            sniff_tx: None,
            sniff_rx: None,
            protocol: Protocol::Tcp,
            l_addr: String::new(),
            r_addr: String::new(),
            l_writer: None,
            r_writer: None,
            l_cookie: 0,
            r_cookie: 0,
            skipped: false,
            offloaded: false,
        }
    }

    /// Creates a link whose first sniff is awaited by other tasks.
    pub fn with_sniff() -> Self {
        let mut link = Self::new();
        let (tx, rx) = watch::channel(false);
        link.sniff_tx = Some(tx);
        link.sniff_rx = Some(rx);
        link
    }

    /// Writes bytes to the client side (`ConnLink.LConn.Write`).
    pub fn write_l(&self, bytes: &[u8]) -> io::Result<()> {
        match &self.l_writer {
            Some(writer) => writer.write(bytes),
            None => Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "redirect client connection is nil",
            )),
        }
    }

    /// Writes bytes to the server side (`ConnLink.RConn.Write`).
    pub fn write_r(&self, bytes: &[u8]) -> io::Result<()> {
        match &self.r_writer {
            Some(writer) => writer.write(bytes),
            None => Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "server connection is nil",
            )),
        }
    }

    /// Marks the first sniff as done (`DoneSniff`); idempotent.
    pub fn done_sniff(&self) {
        if let Some(tx) = &self.sniff_tx {
            let _ = tx.send(true);
        }
    }

    /// Waits until [`Self::done_sniff`] has been called.
    pub async fn wait_sniff_done(&self) {
        let Some(mut receiver) = self.sniff_rx.clone() else {
            return;
        };
        if *receiver.borrow() {
            return;
        }
        let _ = receiver.wait_for(|done| *done).await;
    }

    /// `ConnLink.LIP`.
    pub fn l_ip(&self) -> String {
        self.l_conn
            .as_ref()
            .and_then(|conn| conn.peer_addr().ok())
            .map(|addr| addr.ip().to_string())
            .unwrap_or_default()
    }

    /// `ConnLink.RIP`.
    pub fn r_ip(&self) -> String {
        self.r_conn
            .as_ref()
            .and_then(|conn| conn.peer_addr().ok())
            .map(|addr| addr.ip().to_string())
            .unwrap_or_default()
    }

    /// `ConnLink.LPort`.
    pub fn l_port(&self) -> String {
        self.l_conn
            .as_ref()
            .and_then(|conn| conn.peer_addr().ok())
            .map(|addr| addr.port().to_string())
            .unwrap_or_default()
    }

    /// `ConnLink.RPort`.
    pub fn r_port(&self) -> String {
        self.r_conn
            .as_ref()
            .and_then(|conn| conn.peer_addr().ok())
            .map(|addr| addr.port().to_string())
            .unwrap_or_default()
    }

    /// `ConnLink.LFD`.
    pub fn l_fd(&self) -> io::Result<i32> {
        self.l_conn
            .as_ref()
            .map(|conn| conn.as_raw_fd())
            .ok_or_else(|| io::Error::from(io::ErrorKind::NotConnected))
    }

    /// `ConnLink.RFD`.
    pub fn r_fd(&self) -> io::Result<i32> {
        self.r_conn
            .as_ref()
            .map(|conn| conn.as_raw_fd())
            .ok_or_else(|| io::Error::from(io::ErrorKind::NotConnected))
    }

    /// `ConnLink.LSOCookie`.
    pub fn l_socookie(&mut self) -> io::Result<u64> {
        if self.l_cookie != 0 {
            return Ok(self.l_cookie);
        }
        let cookie = match &self.l_conn {
            Some(conn) => socket_cookie(conn)?,
            None => return Err(io::Error::from(io::ErrorKind::NotConnected)),
        };
        self.l_cookie = cookie;
        Ok(cookie)
    }

    /// `ConnLink.RSOCookie`.
    pub fn r_socookie(&mut self) -> io::Result<u64> {
        if self.r_cookie != 0 {
            return Ok(self.r_cookie);
        }
        let cookie = match &self.r_conn {
            Some(conn) => socket_cookie(conn)?,
            None => return Err(io::Error::from(io::ErrorKind::NotConnected)),
        };
        self.r_cookie = cookie;
        Ok(cookie)
    }

    /// Copies client → server until EOF, then half-closes both directions
    /// (`CopyLR`). The Go code uses a one-byte buffer; the port uses a normal
    /// 32 KiB copy buffer.
    pub async fn copy_lr(&mut self) -> io::Result<u64> {
        let (Some(l), Some(r)) = (self.l_conn.as_mut(), self.r_conn.as_mut()) else {
            return Ok(0);
        };
        let result = tokio::io::copy(l, r).await;
        let _ = shutdown_write(r);
        let _ = shutdown_read(l);
        match &result {
            Ok(bytes) => log::debug!("CopyLR done bytes={}", bytes),
            Err(error) => log::debug!("CopyLR done error={}", error),
        }
        result
    }

    /// Copies server → client until EOF, then half-closes both directions
    /// (`CopyRL`).
    pub async fn copy_rl(&mut self) -> io::Result<u64> {
        let (Some(l), Some(r)) = (self.l_conn.as_mut(), self.r_conn.as_mut()) else {
            return Ok(0);
        };
        let result = tokio::io::copy(r, l).await;
        let _ = shutdown_write(l);
        let _ = shutdown_read(r);
        match &result {
            Ok(bytes) => log::debug!("CopyRL done bytes={}", bytes),
            Err(error) => log::debug!("CopyRL done error={}", error),
        }
        result
    }

    /// Closes the client→server half (`CloseLR`).
    pub fn close_lr(&self) -> io::Result<()> {
        if let Some(l) = &self.l_conn {
            let _ = shutdown_read(l);
        }
        if let Some(r) = &self.r_conn {
            let _ = shutdown_write(r);
        }
        Ok(())
    }

    /// Closes the server→client half (`CloseRL`).
    pub fn close_rl(&self) -> io::Result<()> {
        if let Some(r) = &self.r_conn {
            let _ = shutdown_read(r);
        }
        if let Some(l) = &self.l_conn {
            let _ = shutdown_write(l);
        }
        Ok(())
    }

    /// Closes both connections (`Close`).
    pub fn close(&mut self) {
        self.l_conn.take();
        self.r_conn.take();
    }
}

impl fmt::Debug for ConnLink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnLink")
            .field("LAddr", &self.l_addr)
            .field("RAddr", &self.r_addr)
            .finish_non_exhaustive()
    }
}
