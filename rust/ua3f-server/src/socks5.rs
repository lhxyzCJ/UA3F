//! `internal/server/socks5`: the SOCKS5 proxy server mode.
//!
//! A self-contained SOCKS5 implementation (the Go code uses
//! `github.com/luyuhuang/subsocks/socks`): no-auth handshake, `CONNECT`,
//! `BIND` and `UDP ASSOCIATE`. `CONNECT`/`BIND` links are handed to
//! [`BaseServer::serve_conn_link`]; UDP traffic is relayed directly.

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

use ua3f_core::common::{ConnStream, Rewriter, Server, ServerError, TcpConn};
use ua3f_core::config::Config;
use ua3f_core::sniff::Protocol;
use ua3f_core::statistics::Recorder;
use ua3f_mitm::mitm::MiddleMan;
use ua3f_netfilter::bpf::Sockmap;
use ua3f_rewrite::rewrite::new_rewriter;

use crate::base::{self, BaseServer};
use crate::tproxy::listen_backlog;

const VERSION: u8 = 0x05;
const METHOD_NO_AUTH: u8 = 0x00;
const CMD_CONNECT: u8 = 0x01;
const CMD_BIND: u8 = 0x02;
const CMD_UDP: u8 = 0x03;
const ATYP_IPV4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x03;
const ATYP_IPV6: u8 = 0x04;
const REP_SUCCEEDED: u8 = 0x00;
const REP_FAILURE: u8 = 0x01;
const REP_HOST_UNREACHABLE: u8 = 0x04;

/// `base.SO_MARK`.
pub const SO_MARK: i32 = 0xc9;

/// A SOCKS5 address (`socks.Addr`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Address {
    pub ip: Option<IpAddr>,
    /// Raw DNS bytes: Go keeps the original string bytes (`socks.Addr.Decode`).
    pub domain: Option<Vec<u8>>,
    pub port: u16,
}

impl Address {
    pub fn from_socket_addr(addr: SocketAddr) -> Self {
        // A dual-stack (`IPV6_V6ONLY=0`) socket reports IPv4 peers as
        // `::ffff:a.b.c.d`; Go's `net` package unmaps them, so replies must
        // use ATYP IPv4 rather than an IPv6-mapped address.
        Self {
            ip: Some(addr.ip().to_canonical()),
            domain: None,
            port: addr.port(),
        }
    }

    /// Resolves the address to a socket address (`net.ResolveTCPAddr`).
    pub async fn resolve(&self) -> io::Result<SocketAddr> {
        if let Some(ip) = self.ip {
            return Ok(SocketAddr::new(ip, self.port));
        }
        let domain = self.domain.as_deref().unwrap_or_default();
        // Go keeps the raw DNS bytes in a string and hands them to the
        // resolver. Rust's resolver needs `&str`; reject invalid UTF-8 instead
        // of `from_utf8_lossy` (which would substitute U+FFFD and could
        // resolve a different host).
        let domain = std::str::from_utf8(domain)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid UTF-8 domain"))?;
        let mut addrs = tokio::net::lookup_host((domain, self.port)).await?;
        addrs
            .next()
            .ok_or_else(|| io::Error::new(io::ErrorKind::AddrNotAvailable, "no address resolved"))
    }
}

impl std::fmt::Display for Address {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match (&self.ip, &self.domain) {
            // `net.JoinHostPort`: IPv6 literals are bracketed. Go's `net.IP`
            // string form also unmaps IPv4-mapped IPv6 addresses.
            (Some(ip), _) => write!(f, "{}", SocketAddr::new(ip.to_canonical(), self.port)),
            (None, Some(domain)) => {
                write!(f, "{}:{}", String::from_utf8_lossy(domain), self.port)
            }
            (None, None) => write!(f, "0.0.0.0:{}", self.port),
        }
    }
}

async fn read_address<R: AsyncReadExt + Unpin>(reader: &mut R, atyp: u8) -> io::Result<Address> {
    match atyp {
        ATYP_IPV4 => {
            let mut octets = [0u8; 4];
            reader.read_exact(&mut octets).await?;
            let port = reader.read_u16().await?;
            Ok(Address {
                ip: Some(IpAddr::V4(Ipv4Addr::from(octets))),
                domain: None,
                port,
            })
        }
        ATYP_IPV6 => {
            let mut octets = [0u8; 16];
            reader.read_exact(&mut octets).await?;
            let port = reader.read_u16().await?;
            Ok(Address {
                ip: Some(IpAddr::V6(std::net::Ipv6Addr::from(octets))),
                domain: None,
                port,
            })
        }
        ATYP_DOMAIN => {
            let length = reader.read_u8().await? as usize;
            let mut bytes = vec![0u8; length];
            reader.read_exact(&mut bytes).await?;
            let port = reader.read_u16().await?;
            Ok(Address {
                ip: None,
                domain: Some(bytes),
                port,
            })
        }
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported address type {other}"),
        )),
    }
}

async fn write_address<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    address: &Address,
) -> io::Result<()> {
    match (&address.ip, &address.domain) {
        (Some(IpAddr::V4(ip)), _) => {
            writer.write_all(&[ATYP_IPV4]).await?;
            writer.write_all(&ip.octets()).await?;
        }
        (Some(IpAddr::V6(ip)), _) => {
            writer.write_all(&[ATYP_IPV6]).await?;
            writer.write_all(&ip.octets()).await?;
        }
        (None, Some(domain)) => {
            writer.write_all(&[ATYP_DOMAIN, domain.len() as u8]).await?;
            writer.write_all(domain).await?;
        }
        (None, None) => {
            writer.write_all(&[ATYP_IPV4, 0, 0, 0, 0]).await?;
        }
    }
    writer.write_all(&address.port.to_be_bytes()).await
}

/// A SOCKS5 request (`socks.Request`).
#[derive(Debug, Clone)]
pub struct Request {
    pub cmd: u8,
    pub address: Address,
}

async fn read_request<R: AsyncReadExt + Unpin>(reader: &mut R) -> io::Result<Request> {
    let mut head = [0u8; 4];
    reader.read_exact(&mut head).await?;
    if head[0] != VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid SOCKS version",
        ));
    }
    let address = read_address(reader, head[3]).await?;
    Ok(Request {
        cmd: head[1],
        address,
    })
}

async fn write_reply<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    reply: u8,
    address: Option<&Address>,
) -> io::Result<()> {
    writer.write_all(&[VERSION, reply, 0]).await?;
    match address {
        Some(address) => write_address(writer, address).await,
        None => {
            write_address(
                writer,
                &Address {
                    ip: Some(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
                    domain: None,
                    port: 0,
                },
            )
            .await
        }
    }
}

async fn handshake(stream: &mut TcpStream) -> io::Result<()> {
    let version = stream.read_u8().await?;
    if version != VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid SOCKS version",
        ));
    }
    let count = stream.read_u8().await? as usize;
    // subsocks `ReadMethods` rejects an empty method list before writing
    // anything; Go's server then closes the connection without a reply.
    if count == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "socks5 no methods offered",
        ));
    }
    let mut methods = vec![0u8; count];
    stream.read_exact(&mut methods).await?;
    if !methods.contains(&METHOD_NO_AUTH) {
        // Go's `handShake` calls `socks.WriteMethod(socks.MethodNoAuth, conn)`
        // unconditionally before reporting "methods is not acceptable", even
        // when 0x00 was not offered.
        let _ = stream.write_all(&[VERSION, METHOD_NO_AUTH]).await;
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "socks5 methods is not acceptable",
        ));
    }
    stream.write_all(&[VERSION, METHOD_NO_AUTH]).await
}

struct Socks5ServerInner {
    base: BaseServer,
    so_mark: i32,
}

/// `socks5.Server`.
pub struct Socks5Server {
    base: BaseServer,
    listener: Option<std::net::TcpListener>,
    done: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<()>>,
    so_mark: i32,
}

impl Socks5Server {
    /// `socks5.New`.
    pub fn new(
        cfg: Arc<Config>,
        rewriter: Arc<dyn Rewriter>,
        recorder: Arc<Recorder>,
        middle_man: Option<Arc<MiddleMan>>,
    ) -> Self {
        Self {
            base: BaseServer::new(cfg, rewriter, recorder, middle_man),
            listener: None,
            done: None,
            task: None,
            so_mark: SO_MARK,
        }
    }

    /// Installs the shared BPF sockmap (Go passes `sm` to `socks5.New`).
    pub fn with_sockmap(mut self, sockmap: Option<Arc<Sockmap>>) -> Self {
        self.base.sockmap = sockmap;
        self
    }

    fn start_with_listener(&mut self, listener: std::net::TcpListener) -> Result<(), ServerError> {
        listener.set_nonblocking(true)?;
        let inner = Arc::new(Socks5ServerInner {
            base: BaseServer::new(
                self.base.cfg.clone(),
                self.base.rewriter.clone(),
                self.base.recorder.clone(),
                self.base.middle_man.clone(),
            )
            .with_sockmap(self.base.sockmap.clone()),
            so_mark: self.so_mark,
        });
        let (done_tx, mut done_rx) = oneshot::channel::<()>();
        self.listener = Some(listener.try_clone()?);
        self.done = Some(done_tx);
        self.task = Some(tokio::spawn(async move {
            let listener = match TcpListener::from_std(listener) {
                Ok(listener) => listener,
                Err(error) => {
                    log::error!("s.listener error={error}");
                    return;
                }
            };
            loop {
                tokio::select! {
                    _ = &mut done_rx => return,
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((client, _peer)) => {
                                let inner = inner.clone();
                                tokio::spawn(async move {
                                    inner.handle_client(client).await;
                                });
                            }
                            Err(error) => {
                                log::error!("s.listener.Accept error={error}");
                                tokio::time::sleep(Duration::from_secs(1)).await;
                            }
                        }
                    }
                }
            }
        }));
        Ok(())
    }
}

/// `net.Listen("tcp", addr)` parity: `SO_REUSEADDR` plus the host
/// `somaxconn` backlog. std's `TcpListener::bind` would use 128.
fn bind_socks5_listener(addr: &str) -> io::Result<std::net::TcpListener> {
    let mut addresses = addr.to_socket_addrs()?;
    let address = addresses.next().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("no socket address for {addr}"),
        )
    })?;
    let domain = if address.is_ipv4() {
        socket2::Domain::IPV4
    } else {
        socket2::Domain::IPV6
    };
    let socket = socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))?;
    socket.set_reuse_address(true)?;
    if address.is_ipv6() && address.ip().is_unspecified() {
        let _ = socket.set_only_v6(false);
    }
    socket.bind(&address.into())?;
    socket.listen(listen_backlog())?;
    socket.set_nonblocking(true)?;
    Ok(std::net::TcpListener::from(socket))
}

impl Server for Socks5Server {
    fn start(&mut self) -> Result<(), ServerError> {
        if self.listener.is_none() {
            let addr = format!("{}:{}", self.base.cfg.bind_address, self.base.cfg.port);
            let listener = bind_socks5_listener(&addr)
                .map_err(|error| ServerError::Message(format!("net.Listen: {error}")))?;
            self.start_with_listener(listener)?;
        } else {
            let listener = self.listener.take().expect("listener");
            self.start_with_listener(listener)?;
        }
        self.base.recorder.start();
        Ok(())
    }

    fn close(&mut self) -> Result<(), ServerError> {
        if let Some(done) = self.done.take() {
            let _ = done.send(());
        }
        if let Some(task) = self.task.take() {
            task.abort();
        }
        self.listener = None;
        Ok(())
    }

    fn restart(&mut self, cfg: &Config) -> Result<Box<dyn Server>, ServerError> {
        // Go `Restart` builds the replacement rewriter/MiddleMan/new server
        // before stopping the old one, then starts it on the inherited
        // listener. Construction errors leave the old server serving.
        let rewriter = new_rewriter(cfg, Some(self.base.recorder.clone()))
            .map_err(|error| ServerError::Message(format!("rewrite.New: {error}")))?;
        let middle_man = MiddleMan::new(cfg)
            .map_err(|error| ServerError::Message(format!("mitm.NewMiddleMan: {error}")))?
            .map(Arc::new);
        let inherited_listener = self.listener.take();
        self.close()?;
        let mut server = Socks5Server::new(
            Arc::new(cfg.clone()),
            rewriter,
            self.base.recorder.clone(),
            middle_man,
        )
        .with_sockmap(self.base.sockmap.clone());
        server.listener = inherited_listener;
        server.start()?;
        Ok(Box::new(server))
    }

    fn rewriter(&self) -> Option<Arc<dyn Rewriter>> {
        Some(self.base.rewriter.clone())
    }
}

impl Socks5ServerInner {
    async fn handle_client(&self, mut stream: TcpStream) {
        let src_addr = stream
            .peer_addr()
            .map(|peer| peer.to_string())
            .unwrap_or_default();
        log::info!("New socks5 connection srcAddr={src_addr}");
        if let Err(error) = handshake(&mut stream).await {
            log::error!("s.handShake srcAddr={src_addr} error={error}");
            return;
        }
        let request = match read_request(&mut stream).await {
            Ok(request) => request,
            Err(error) => {
                log::error!("socks.ReadRequest srcAddr={src_addr} error={error}");
                return;
            }
        };
        let result = match request.cmd {
            CMD_CONNECT => self.handle_connect(stream, request, &src_addr).await,
            CMD_BIND => self.handle_bind(stream, &src_addr).await,
            CMD_UDP => self.handle_udp_associate(stream, &src_addr).await,
            other => {
                // Go sends no reply for an unknown command; `HandleClient`
                // logs the error and the deferred close runs.
                Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("socks5 unsupported command {other}"),
                ))
            }
        };
        if let Err(error) = result {
            log::error!("HandleClient srcAddr={src_addr} error={error}");
        }
    }

    async fn handle_connect(
        &self,
        mut stream: TcpStream,
        request: Request,
        src_addr: &str,
    ) -> io::Result<()> {
        let dest_addr = request.address.to_string();
        // Go resolves the `Addr.String()` form; invalid UTF-8 domain bytes
        // cannot be represented and must not be lossily substituted.
        if let Some(domain) = &request.address.domain {
            if std::str::from_utf8(domain).is_err() {
                let _ = write_reply(&mut stream, REP_HOST_UNREACHABLE, None).await;
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid UTF-8 domain",
                ));
            }
        }
        let dest = match base::connect_async(dest_addr.clone(), self.so_mark).await {
            Ok(dest) => dest,
            Err(error) => {
                let _ = write_reply(&mut stream, REP_HOST_UNREACHABLE, None).await;
                return Err(io::Error::new(
                    error.kind(),
                    format!("base.Connect: {error}, dest: {dest_addr}"),
                ));
            }
        };
        write_reply(&mut stream, REP_SUCCEEDED, None).await?;
        let client: Box<dyn ConnStream> = match TcpConn::new(stream) {
            Ok(conn) => Box::new(conn),
            Err(error) => {
                return Err(error);
            }
        };
        let server: Box<dyn ConnStream> = match TcpConn::new(dest) {
            Ok(conn) => Box::new(conn),
            Err(error) => {
                return Err(error);
            }
        };
        self.base
            .serve_conn_link(
                client,
                server,
                src_addr.to_string(),
                dest_addr,
                Protocol::Tcp,
            )
            .await;
        Ok(())
    }

    async fn handle_bind(&self, mut stream: TcpStream, src_addr: &str) -> io::Result<()> {
        let listener = match bind_dual_stack_tcp() {
            Ok(listener) => listener,
            Err(error) => {
                let _ = write_reply(&mut stream, REP_FAILURE, None).await;
                return Err(io::Error::new(
                    error.kind(),
                    format!("net.ListenTCP: {error}"),
                ));
            }
        };
        listener.set_nonblocking(true)?;
        let local_addr = listener.local_addr()?;
        let mut advertised = local_addr;
        if advertised.ip().is_unspecified() {
            if let Ok(client_local) = stream.local_addr() {
                advertised.set_ip(client_local.ip());
            }
        }
        write_reply(
            &mut stream,
            REP_SUCCEEDED,
            Some(&Address::from_socket_addr(advertised)),
        )
        .await?;
        let listener = TcpListener::from_std(listener)?;
        // Go closes the listener immediately after `AcceptTCP`, and on an
        // accept error writes a second `Failure` reply to the control
        // connection before returning the error.
        let (new_conn, remote) = accept_bind_connection(listener, &mut stream)
            .await
            .map_err(|error| {
                io::Error::new(error.kind(), format!("listener.AcceptTCP: {error}"))
            })?;
        write_reply(
            &mut stream,
            REP_SUCCEEDED,
            Some(&Address::from_socket_addr(remote)),
        )
        .await?;
        let client: Box<dyn ConnStream> = match TcpConn::new(stream) {
            Ok(conn) => Box::new(conn),
            Err(error) => return Err(error),
        };
        let server: Box<dyn ConnStream> = match TcpConn::new(new_conn) {
            Ok(conn) => Box::new(conn),
            Err(error) => return Err(error),
        };
        self.base
            .serve_conn_link(
                client,
                server,
                src_addr.to_string(),
                remote.to_string(),
                Protocol::Tcp,
            )
            .await;
        Ok(())
    }

    async fn handle_udp_associate(&self, mut stream: TcpStream, src_addr: &str) -> io::Result<()> {
        let udp = match bind_dual_stack_udp() {
            Ok(socket) => socket,
            Err(error) => {
                let _ = write_reply(&mut stream, REP_FAILURE, None).await;
                return Err(io::Error::new(
                    error.kind(),
                    format!("net.ListenUDP: {error}"),
                ));
            }
        };
        udp.set_nonblocking(true)?;
        let local_addr = udp.local_addr()?;
        let mut advertised = local_addr;
        if advertised.ip().is_unspecified() {
            if let Ok(client_local) = stream.local_addr() {
                advertised.set_ip(client_local.ip());
            }
        }
        write_reply(
            &mut stream,
            REP_SUCCEEDED,
            Some(&Address::from_socket_addr(advertised)),
        )
        .await?;
        let udp = UdpSocket::from_std(udp)?;
        log::info!("UDP associate established srcAddr={src_addr} udpAddr={local_addr}");
        self.tunnel_udp(stream, udp, src_addr).await;
        Ok(())
    }

    async fn tunnel_udp(&self, mut conn: TcpStream, udp: UdpSocket, src_addr: &str) {
        // Mirrors Go `tunnelUDP`: the UDP relay loop runs with its own 30 s
        // read deadline, while the TCP control connection is monitored with a
        // one-minute read deadline. The deadlines are independent: UDP traffic
        // does not keep the association alive and stray TCP bytes do not reset
        // the UDP deadline. EOF/error/deadline on TCP stops the association.
        let tcp_remote_ip = conn.peer_addr().ok().map(|peer| peer.ip().to_canonical());
        let client_udp_addr: Arc<Mutex<Option<SocketAddr>>> = Arc::new(Mutex::new(None));
        let shared_client = client_udp_addr.clone();
        let udp_src_addr = src_addr.to_string();
        let udp_task = tokio::spawn(async move {
            let mut buffer = vec![0u8; 64 * 1024];
            loop {
                let received =
                    match tokio::time::timeout(Duration::from_secs(30), udp.recv_from(&mut buffer))
                        .await
                    {
                        Ok(Ok(pair)) => pair,
                        Ok(Err(error)) => {
                            log::error!("udp.ReadFrom srcAddr={udp_src_addr} error={error}");
                            continue;
                        }
                        Err(_) => continue,
                    };
                let (length, addr) = received;
                let is_from_client = tcp_remote_ip == Some(addr.ip().to_canonical());
                if is_from_client {
                    *shared_client.lock().unwrap() = Some(addr);
                    match parse_udp_datagram(&buffer[..length]) {
                        Ok((dest, data)) => match dest.resolve().await {
                            Ok(dest_addr) => {
                                if let Err(error) = udp.send_to(data, dest_addr).await {
                                    log::error!("udp.WriteTo dest error srcAddr={udp_src_addr} destAddr={dest_addr} error={error}");
                                }
                            }
                            Err(error) => {
                                log::error!("net.ResolveUDPAddr error srcAddr={udp_src_addr} destAddr={dest} error={error}");
                            }
                        },
                        Err(error) => {
                            log::error!(
                                "socks.ReadUDPDatagram error srcAddr={udp_src_addr} error={error}"
                            );
                        }
                    }
                } else {
                    let Some(client_udp_addr) = *shared_client.lock().unwrap() else {
                        continue;
                    };
                    let source = Address::from_socket_addr(addr);
                    let datagram = build_udp_datagram(&source, &buffer[..length]);
                    if let Err(error) = udp.send_to(&datagram, client_udp_addr).await {
                        log::debug!(
                            "udp.WriteTo client error srcAddr={udp_src_addr} error={error}"
                        );
                    }
                }
            }
        });

        let mut monitor = [0u8; 1];
        loop {
            match tokio::time::timeout(Duration::from_secs(60), conn.read(&mut monitor)).await {
                Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
                // Stray TCP bytes are ignored but do not reset the UDP timer.
                Ok(Ok(_)) => continue,
            }
        }
        udp_task.abort();
        log::info!("TCP connection closed, stopping UDP relay srcAddr={src_addr}");
    }
}

/// Binds an unspecified TCP port like Go's `net.ListenTCP("tcp", nil)`:
/// an IPv6 socket with `IPV6_V6ONLY=0` (dual-stack), falling back to IPv4
/// when IPv6 is unavailable.
fn bind_dual_stack_tcp() -> io::Result<std::net::TcpListener> {
    let socket = socket2::Socket::new(
        socket2::Domain::IPV6,
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    );
    if let Ok(socket) = socket {
        if socket.set_only_v6(false).is_ok() {
            let address: std::net::SocketAddr = "[::]:0".parse().expect("IPv6 unspecified");
            let backlog = listen_backlog();
            if socket.set_reuse_address(true).is_ok()
                && socket.bind(&address.into()).is_ok()
                && socket.listen(backlog).is_ok()
            {
                socket.set_nonblocking(true)?;
                return Ok(std::net::TcpListener::from(socket));
            }
        }
    }
    let socket = socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )?;
    socket.set_reuse_address(true)?;
    let address: std::net::SocketAddr = "0.0.0.0:0".parse().expect("IPv4 unspecified");
    socket.bind(&address.into())?;
    socket.listen(listen_backlog())?;
    socket.set_nonblocking(true)?;
    Ok(std::net::TcpListener::from(socket))
}

/// `listener.AcceptTCP` in `handleBind`: the Go server closes the listener
/// right after accept returns and, on failure, sends `Failure` with the zero
/// address on the control connection as a best-effort second reply.
async fn accept_bind_connection(
    listener: TcpListener,
    control: &mut TcpStream,
) -> io::Result<(TcpStream, SocketAddr)> {
    let accepted = listener.accept().await;
    drop(listener);
    match accepted {
        Ok(connection) => Ok(connection),
        Err(error) => {
            if let Err(write_error) = write_reply(control, REP_FAILURE, None).await {
                log::error!("socks.NewReply.Write error={write_error}");
            }
            Err(error)
        }
    }
}

/// UDP counterpart of [`bind_dual_stack_tcp`] (`net.ListenUDP("udp", nil)`).
fn bind_dual_stack_udp() -> io::Result<std::net::UdpSocket> {
    let socket = socket2::Socket::new(
        socket2::Domain::IPV6,
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    );
    if let Ok(socket) = socket {
        if socket.set_only_v6(false).is_ok() {
            let address: std::net::SocketAddr = "[::]:0".parse().expect("IPv6 unspecified");
            if socket.bind(&address.into()).is_ok() {
                socket.set_nonblocking(true)?;
                return Ok(std::net::UdpSocket::from(socket));
            }
        }
    }
    std::net::UdpSocket::bind(("0.0.0.0", 0))
}

/// Parses a SOCKS5 UDP datagram (`socks.ReadUDPDatagram`).
fn parse_udp_datagram(bytes: &[u8]) -> io::Result<(Address, &[u8])> {
    if bytes.len() < 4 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "short UDP datagram",
        ));
    }
    let reserved = u16::from_be_bytes([bytes[0], bytes[1]]);
    // bytes[2] is FRAG. subsocks/Go ignores it (no fragmentation support); we
    // keep the same behavior and always treat the datagram as complete.
    let atyp = bytes[3];
    let mut offset = 4;
    let (address, length) = match atyp {
        ATYP_IPV4 => {
            if bytes.len() < offset + 4 + 2 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "short UDP datagram",
                ));
            }
            let ip = IpAddr::V4(Ipv4Addr::from([
                bytes[offset],
                bytes[offset + 1],
                bytes[offset + 2],
                bytes[offset + 3],
            ]));
            offset += 4;
            let port = u16::from_be_bytes([bytes[offset], bytes[offset + 1]]);
            offset += 2;
            (
                Address {
                    ip: Some(ip),
                    domain: None,
                    port,
                },
                offset,
            )
        }
        ATYP_IPV6 => {
            if bytes.len() < offset + 16 + 2 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "short UDP datagram",
                ));
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&bytes[offset..offset + 16]);
            let ip = IpAddr::V6(std::net::Ipv6Addr::from(octets));
            offset += 16;
            let port = u16::from_be_bytes([bytes[offset], bytes[offset + 1]]);
            offset += 2;
            (
                Address {
                    ip: Some(ip),
                    domain: None,
                    port,
                },
                offset,
            )
        }
        ATYP_DOMAIN => {
            if bytes.len() < offset + 1 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "short UDP datagram",
                ));
            }
            let name_len = bytes[offset] as usize;
            offset += 1;
            if bytes.len() < offset + name_len + 2 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "short UDP datagram",
                ));
            }
            let domain = bytes[offset..offset + name_len].to_vec();
            offset += name_len;
            let port = u16::from_be_bytes([bytes[offset], bytes[offset + 1]]);
            offset += 2;
            (
                Address {
                    ip: None,
                    domain: Some(domain),
                    port,
                },
                offset,
            )
        }
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported address type {other}"),
            ))
        }
    };
    // Nonzero RSV selects the extended UDP-over-TCP framing: RSV is the
    // declared payload length and trailing bytes are ignored (Go
    // `ReadUDPDatagram`). Standard datagrams use the rest of the packet.
    let end = if reserved != 0 {
        let end = length
            .checked_add(reserved as usize)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "short UDP datagram"))?;
        if end > bytes.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "short UDP datagram",
            ));
        }
        end
    } else {
        bytes.len()
    };
    Ok((address, &bytes[length..end]))
}

/// Serializes a SOCKS5 UDP datagram (`socks.NewUDPDatagram`).
fn build_udp_datagram(source: &Address, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + 32);
    // `RSV(2) | FRAG(1) | ATYP(1) | ADDR | PORT` (subsocks `UDPHeader.Write`).
    out.extend_from_slice(&[0, 0, 0, 0]); // RSV, RSV, FRAG, ATYP placeholder
    match (&source.ip, &source.domain) {
        (Some(IpAddr::V4(ip)), _) => {
            out[3] = ATYP_IPV4;
            out.extend_from_slice(&ip.octets());
        }
        (Some(IpAddr::V6(ip)), _) => {
            out[3] = ATYP_IPV6;
            out.extend_from_slice(&ip.octets());
        }
        (None, Some(domain)) => {
            out[3] = ATYP_DOMAIN;
            out.push(domain.len() as u8);
            out.extend_from_slice(domain);
        }
        (None, None) => {
            out[3] = ATYP_IPV4;
            out.extend_from_slice(&[0, 0, 0, 0]);
        }
    }
    out.extend_from_slice(&source.port.to_be_bytes());
    out.extend_from_slice(data);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_listeners_use_the_somaxconn_backlog_policy() {
        let listener = bind_socks5_listener("127.0.0.1:0").expect("bind socks5 listener");
        assert!(listener.local_addr().expect("addr").port() > 0);
        let bind_listener = bind_dual_stack_tcp().expect("bind BIND listener");
        assert!(bind_listener.local_addr().expect("addr").port() > 0);
        assert!(listen_backlog() > 0);
    }

    #[test]
    fn parses_standard_udp_datagram() {
        let datagram = [0, 0, 0, ATYP_IPV4, 127, 0, 0, 1, 0, 80, b'h', b'i'];
        let (address, data) = parse_udp_datagram(&datagram).expect("parse");
        assert_eq!(
            address,
            Address {
                ip: Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))),
                domain: None,
                port: 80,
            }
        );
        assert_eq!(data, b"hi");
    }

    #[test]
    fn nonzero_rsv_declares_the_extended_payload_length() {
        // RSV = 3 (UDP-over-TCP extended framing): only three data bytes.
        let datagram = [
            0, 3, 0, ATYP_IPV4, 127, 0, 0, 1, 0, 80, b'a', b'b', b'c', b'x', b'y',
        ];
        let (_, data) = parse_udp_datagram(&datagram).expect("parse");
        assert_eq!(data, b"abc");
    }

    #[test]
    fn preserves_non_utf8_domain_bytes() {
        let datagram = [0, 0, 0, ATYP_DOMAIN, 3, 0xff, 0xfe, 0xfd, 0, 80, b'o', b'k'];
        let (address, data) = parse_udp_datagram(&datagram).expect("parse");
        assert_eq!(address.domain.as_deref(), Some(&[0xff, 0xfe, 0xfd][..]));
        assert_eq!(data, b"ok");
    }

    #[test]
    fn rejects_short_extended_udp_datagrams() {
        let datagram = [0, 9, 0, ATYP_IPV4, 127, 0, 0, 1, 0, 80, b'a'];
        assert!(parse_udp_datagram(&datagram).is_err());
    }

    #[tokio::test]
    async fn bind_accept_failure_writes_failure_reply() {
        use std::os::fd::{FromRawFd, IntoRawFd};

        // A bound socket that never called `listen()` makes `accept()` fail,
        // reproducing the second-reply path without needing the real BIND
        // listener to be closed at a precise moment.
        let socket = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        )
        .expect("socket");
        let address: socket2::SockAddr = "127.0.0.1:0".parse::<SocketAddr>().expect("addr").into();
        socket.bind(&address).expect("bind");
        let std_listener = unsafe { std::net::TcpListener::from_raw_fd(socket.into_raw_fd()) };
        std_listener.set_nonblocking(true).expect("nonblocking");
        let listener = TcpListener::from_std(std_listener).expect("tokio listener");

        let control_listener = TcpListener::bind("127.0.0.1:0").await.expect("control");
        let control_addr = control_listener.local_addr().expect("addr");
        let client = tokio::spawn(async move {
            let mut stream = TcpStream::connect(control_addr).await.expect("connect");
            let mut reply = [0u8; 10];
            stream.read_exact(&mut reply).await.expect("read reply");
            reply
        });
        let (mut control, _) = control_listener.accept().await.expect("accept control");

        accept_bind_connection(listener, &mut control)
            .await
            .expect_err("accept on a non-listening socket must fail");
        let reply = client.await.expect("client");
        assert_eq!(
            reply,
            [VERSION, REP_FAILURE, 0, ATYP_IPV4, 0, 0, 0, 0, 0, 0],
            "Go writes Failure with the zero address after a failed accept"
        );
    }
}
