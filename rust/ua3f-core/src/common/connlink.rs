//! Port of `internal/common/connlink.go`: a client/server connection pair
//! with sniff coordination and Linux socket cookies.
//!
//! The Go fields are `net.Conn`, which lets MitM replace the plain TCP
//! connections with TLS connections in place. The Rust port keeps that
//! ability with a [`ConnStream`] trait object (`TcpConn` for plain TCP, the
//! MitM crate's TLS wrapper otherwise).

use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::{AsRawFd, RawFd};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::watch;

use crate::sniff::Protocol;

/// Linux `SO_COOKIE` socket option (uapi/asm-generic/socket.h).
const SO_COOKIE: libc::c_int = 57;

fn shutdown_fd(fd: RawFd, how: libc::c_int) -> io::Result<()> {
    let rc = unsafe { libc::shutdown(fd, how) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Returns the Linux `SO_COOKIE` value for `fd` (`socookie` in Go).
///
/// The BPF sockmap uses the cookie as a stable key that outlives the file
/// descriptor, which is what makes cleanup after the streams have been split
/// and dropped safe.
pub fn socket_cookie(fd: RawFd) -> io::Result<u64> {
    let mut cookie: u64 = 0;
    let mut length = std::mem::size_of::<u64>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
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

/// A byte stream [`ConnLink`] can own: plain TCP or a TLS-wrapped stream.
pub trait ConnStream: AsyncRead + AsyncWrite + Unpin + Send {
    /// Half-closes the read side (`(*net.TCPConn).CloseRead`); no-op for
    /// streams that do not support it.
    fn shutdown_read(&self) -> io::Result<()> {
        Ok(())
    }

    /// Half-closes the write side (`(*net.TCPConn).CloseWrite`); no-op for
    /// streams that do not support it.
    fn shutdown_write(&self) -> io::Result<()> {
        Ok(())
    }

    /// Remote address of the peer, when the stream is backed by a socket.
    ///
    /// `ConnLink` uses this to fill `LIP`/`RIP`/`LPort`/`RPort`, which the
    /// `SRC-IP`/`IP-CIDR`/`DEST-PORT` rules and `TrySkip` depend on.
    fn peer_addr(&self) -> Option<SocketAddr> {
        None
    }

    /// Raw file descriptor, when the stream is backed by a socket.
    fn raw_fd(&self) -> Option<std::os::fd::RawFd> {
        None
    }
}

/// A plain TCP connection (`*net.TCPConn`).
pub struct TcpConn {
    stream: TcpStream,
    fd: RawFd,
}

impl TcpConn {
    pub fn new(stream: TcpStream) -> io::Result<Self> {
        let fd = stream.as_raw_fd();
        Ok(Self { stream, fd })
    }

    pub fn fd(&self) -> RawFd {
        self.fd
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.stream.local_addr()
    }

    pub fn peer_addr(&self) -> io::Result<SocketAddr> {
        self.stream.peer_addr()
    }

    pub fn into_stream(self) -> TcpStream {
        self.stream
    }
}

impl AsyncRead for TcpConn {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for TcpConn {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }
}

impl ConnStream for TcpConn {
    fn shutdown_read(&self) -> io::Result<()> {
        shutdown_fd(self.fd, libc::SHUT_RD)
    }

    fn shutdown_write(&self) -> io::Result<()> {
        shutdown_fd(self.fd, libc::SHUT_WR)
    }

    fn peer_addr(&self) -> Option<SocketAddr> {
        self.stream.peer_addr().ok()
    }

    fn raw_fd(&self) -> Option<std::os::fd::RawFd> {
        Some(self.fd)
    }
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

/// A pair of connections (`common.ConnLink`).
pub struct ConnLink {
    pub l_conn: Option<Arc<tokio::sync::Mutex<Box<dyn ConnStream>>>>,
    pub r_conn: Option<Arc<tokio::sync::Mutex<Box<dyn ConnStream>>>>,

    sniff_tx: Option<watch::Sender<bool>>,
    sniff_rx: Option<watch::Receiver<bool>>,

    protocol: AtomicU8,

    pub l_addr: String,
    pub r_addr: String,

    /// Remote address of the client connection (`LConn.RemoteAddr`).
    pub l_remote: Option<SocketAddr>,
    /// Remote address of the server connection (`RConn.RemoteAddr`).
    pub r_remote: Option<SocketAddr>,

    /// Underlying descriptors, captured before any TLS wrapping.
    pub l_fd: Option<RawFd>,
    pub r_fd: Option<RawFd>,

    /// Client-side byte sink (redirect responses).
    pub l_writer: Option<Arc<dyn ConnWriter>>,
    /// Server-side byte sink.
    pub r_writer: Option<Arc<dyn ConnWriter>>,

    l_cookie: u64,
    r_cookie: u64,

    pub skipped: bool,
    /// Whether this link was offloaded to the BPF sockmap.
    offloaded: AtomicBool,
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
            protocol: AtomicU8::new(protocol_to_u8(Protocol::Tcp)),
            l_addr: String::new(),
            r_addr: String::new(),
            l_remote: None,
            r_remote: None,
            l_fd: None,
            r_fd: None,
            l_writer: None,
            r_writer: None,
            l_cookie: 0,
            r_cookie: 0,
            skipped: false,
            offloaded: AtomicBool::new(false),
        }
    }

    /// The currently detected protocol (`ConnLink.Protocol`).
    pub fn protocol(&self) -> Protocol {
        protocol_from_u8(self.protocol.load(Ordering::Relaxed))
    }

    /// Updates the detected protocol (called while sniffing).
    pub fn set_protocol(&self, protocol: Protocol) {
        self.protocol
            .store(protocol_to_u8(protocol), Ordering::Relaxed);
    }

    /// Creates a link whose first sniff is awaited by other tasks.
    pub fn with_sniff() -> Self {
        let mut link = Self::new();
        let (tx, rx) = watch::channel(false);
        link.sniff_tx = Some(tx);
        link.sniff_rx = Some(rx);
        link
    }

    /// Installs the client-side plain TCP connection (`ConnLink{LConn: ...}`).
    pub fn attach_l(&mut self, conn: TcpConn) -> io::Result<()> {
        let remote = conn.peer_addr()?;
        self.l_remote = Some(remote);
        if self.l_addr.is_empty() {
            self.l_addr = remote.to_string();
        }
        self.l_fd = Some(conn.fd());
        self.l_cookie = 0;
        self.l_conn = Some(Arc::new(tokio::sync::Mutex::new(Box::new(conn))));
        Ok(())
    }

    /// Installs the server-side plain TCP connection (`ConnLink{RConn: ...}`).
    pub fn attach_r(&mut self, conn: TcpConn) -> io::Result<()> {
        let remote = conn.peer_addr()?;
        self.r_remote = Some(remote);
        if self.r_addr.is_empty() {
            self.r_addr = remote.to_string();
        }
        self.r_fd = Some(conn.fd());
        self.r_cookie = 0;
        self.r_conn = Some(Arc::new(tokio::sync::Mutex::new(Box::new(conn))));
        Ok(())
    }

    /// Replaces the client stream in place (MitM).
    pub fn replace_l(&mut self, stream: Box<dyn ConnStream>) {
        self.l_conn = Some(Arc::new(tokio::sync::Mutex::new(stream)));
    }

    /// Replaces the server stream in place (MitM).
    pub fn replace_r(&mut self, stream: Box<dyn ConnStream>) {
        self.r_conn = Some(Arc::new(tokio::sync::Mutex::new(stream)));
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

    /// `ConnLink.DoneSniff`.
    pub fn done_sniff(&self) {
        if let Some(sender) = &self.sniff_tx {
            let _ = sender.send(true);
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
        self.l_remote
            .map(|addr| addr.ip().to_string())
            .unwrap_or_default()
    }

    /// `ConnLink.RIP`.
    pub fn r_ip(&self) -> String {
        self.r_remote
            .map(|addr| addr.ip().to_string())
            .unwrap_or_default()
    }

    /// `ConnLink.LPort`.
    pub fn l_port(&self) -> String {
        self.l_remote
            .map(|addr| addr.port().to_string())
            .unwrap_or_default()
    }

    /// `ConnLink.RPort`.
    pub fn r_port(&self) -> String {
        self.r_remote
            .map(|addr| addr.port().to_string())
            .unwrap_or_default()
    }

    /// Remote IP of the client connection.
    pub fn l_ip_addr(&self) -> Option<IpAddr> {
        self.l_remote.map(|addr| addr.ip())
    }

    /// Remote IP of the server connection.
    pub fn r_ip_addr(&self) -> Option<IpAddr> {
        self.r_remote.map(|addr| addr.ip())
    }

    /// `ConnLink.LFD`.
    pub fn l_fd(&self) -> io::Result<RawFd> {
        self.l_fd
            .ok_or_else(|| io::Error::from(io::ErrorKind::NotConnected))
    }

    /// `ConnLink.RFD`.
    pub fn r_fd(&self) -> io::Result<RawFd> {
        self.r_fd
            .ok_or_else(|| io::Error::from(io::ErrorKind::NotConnected))
    }

    /// `ConnLink.LSOCookie`.
    pub fn l_socookie(&mut self) -> io::Result<u64> {
        if self.l_cookie != 0 {
            return Ok(self.l_cookie);
        }
        let fd = self.l_fd()?;
        self.l_cookie = socket_cookie(fd)?;
        Ok(self.l_cookie)
    }

    /// `ConnLink.RSOCookie`.
    pub fn r_socookie(&mut self) -> io::Result<u64> {
        if self.r_cookie != 0 {
            return Ok(self.r_cookie);
        }
        let fd = self.r_fd()?;
        self.r_cookie = socket_cookie(fd)?;
        Ok(self.r_cookie)
    }

    /// Whether the connection was offloaded to the BPF sockmap
    /// (`ConnLink.Offloaded`).
    pub fn is_offloaded(&self) -> bool {
        self.offloaded.load(Ordering::Relaxed)
    }

    /// Records a successful sockmap offload (`c.Offloaded = true`).
    pub fn set_offloaded(&self, offloaded: bool) {
        self.offloaded.store(offloaded, Ordering::Relaxed);
    }

    /// Copies client → server until EOF, then half-closes both directions
    /// (`CopyLR`).
    pub async fn copy_lr(&mut self) -> io::Result<u64> {
        let (Some(l), Some(r)) = (self.l_conn.clone(), self.r_conn.clone()) else {
            return Ok(0);
        };
        let mut l = l.lock().await;
        let mut r = r.lock().await;
        let result = tokio::io::copy(&mut *l, &mut *r).await;
        let _ = r.shutdown_write();
        let _ = l.shutdown_read();
        match &result {
            Ok(bytes) => log::debug!("CopyLR done bytes={}", bytes),
            Err(error) => log::debug!("CopyLR done error={}", error),
        }
        result
    }

    /// Copies server → client until EOF, then half-closes both directions
    /// (`CopyRL`).
    pub async fn copy_rl(&mut self) -> io::Result<u64> {
        let (Some(l), Some(r)) = (self.l_conn.clone(), self.r_conn.clone()) else {
            return Ok(0);
        };
        let mut l = l.lock().await;
        let mut r = r.lock().await;
        let result = tokio::io::copy(&mut *r, &mut *l).await;
        let _ = l.shutdown_write();
        let _ = r.shutdown_read();
        match &result {
            Ok(bytes) => log::debug!("CopyRL done bytes={}", bytes),
            Err(error) => log::debug!("CopyRL done error={}", error),
        }
        result
    }

    /// Closes the client→server half (`CloseLR`).
    pub fn close_lr(&self) -> io::Result<()> {
        if let Some(l) = &self.l_conn {
            if let Ok(l) = l.try_lock() {
                let _ = l.shutdown_read();
            }
        }
        if let Some(r) = &self.r_conn {
            if let Ok(r) = r.try_lock() {
                let _ = r.shutdown_write();
            }
        }
        Ok(())
    }

    /// Closes the server→client half (`CloseRL`).
    pub fn close_rl(&self) -> io::Result<()> {
        if let Some(r) = &self.r_conn {
            if let Ok(r) = r.try_lock() {
                let _ = r.shutdown_read();
            }
        }
        if let Some(l) = &self.l_conn {
            if let Ok(l) = l.try_lock() {
                let _ = l.shutdown_write();
            }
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

fn protocol_to_u8(protocol: Protocol) -> u8 {
    match protocol {
        Protocol::Tcp => 0,
        Protocol::Http => 1,
        Protocol::Https => 2,
        Protocol::Tls => 3,
        Protocol::WebSocket => 4,
        Protocol::Ssh => 5,
    }
}

fn protocol_from_u8(value: u8) -> Protocol {
    match value {
        1 => Protocol::Http,
        2 => Protocol::Https,
        3 => Protocol::Tls,
        4 => Protocol::WebSocket,
        5 => Protocol::Ssh,
        _ => Protocol::Tcp,
    }
}
