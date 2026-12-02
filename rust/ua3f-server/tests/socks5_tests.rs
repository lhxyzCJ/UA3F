//! Tests for the SOCKS5 server mode.

use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

use ua3f_core::common::Server;
use ua3f_core::config::Config;
use ua3f_core::statistics::Recorder;
use ua3f_rewrite::rewrite::new_rewriter;

use ua3f_server::socks5::Socks5Server;

fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    drop(listener);
    port
}

fn start_server() -> (Socks5Server, u16) {
    let port = free_port();
    let cfg = Config {
        bind_address: "127.0.0.1".to_string(),
        port: i32::from(port),
        ..Default::default()
    };
    let recorder = Arc::new(Recorder::new());
    let rewriter = new_rewriter(&cfg, Some(recorder.clone())).expect("rewriter");
    let mut server = Socks5Server::new(Arc::new(cfg), rewriter, recorder, None);
    server.start().expect("start");
    (server, port)
}

async fn handshake(stream: &mut TcpStream) {
    stream.write_all(&[5, 1, 0]).await.expect("methods");
    let mut response = [0u8; 2];
    stream
        .read_exact(&mut response)
        .await
        .expect("method reply");
    assert_eq!(response, [5, 0]);
}

#[tokio::test]
async fn socks5_connect_tunnels_to_destination() {
    let echo = TcpListener::bind("127.0.0.1:0").await.expect("echo");
    let echo_port = echo.local_addr().expect("addr").port();
    let echo_task = tokio::spawn(async move {
        let (mut stream, _) = echo.accept().await.expect("accept");
        let mut buffer = [0u8; 1024];
        let read = stream.read(&mut buffer).await.expect("read");
        stream.write_all(&buffer[..read]).await.expect("write");
    });

    let (mut server, port) = start_server();
    let mut client = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect");
    handshake(&mut client).await;

    let mut request = vec![5, 1, 0, 1, 127, 0, 0, 1];
    request.extend_from_slice(&echo_port.to_be_bytes());
    client.write_all(&request).await.expect("request");
    let mut reply = [0u8; 10];
    client.read_exact(&mut reply).await.expect("reply");
    assert_eq!(reply[0], 5);
    assert_eq!(reply[1], 0, "reply code: {}", reply[1]);

    client.write_all(b"ping").await.expect("payload");
    let mut echoed = [0u8; 4];
    client.read_exact(&mut echoed).await.expect("echo");
    assert_eq!(&echoed, b"ping");
    let _ = echo_task.await;
    server.close().expect("close");
}

#[tokio::test]
async fn socks5_udp_associate_relays_datagrams() {
    let echo = UdpSocket::bind("127.0.0.2:0").await.expect("udp echo");
    let echo_addr = echo.local_addr().expect("addr");
    let echo_task = tokio::spawn(async move {
        let mut buffer = [0u8; 1024];
        let (read, peer) = echo.recv_from(&mut buffer).await.expect("recv");
        echo.send_to(&buffer[..read], peer).await.expect("send");
    });

    let (mut server, port) = start_server();
    let mut client = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect");
    handshake(&mut client).await;
    client
        .write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
        .await
        .expect("udp associate");
    let mut reply = [0u8; 10];
    client.read_exact(&mut reply).await.expect("reply");
    assert_eq!(reply[0], 5);
    assert_eq!(reply[1], 0, "reply code: {}", reply[1]);
    let udp_proxy_addr = std::net::SocketAddr::from((
        [reply[4], reply[5], reply[6], reply[7]],
        u16::from_be_bytes([reply[8], reply[9]]),
    ));

    let client_udp = UdpSocket::bind("127.0.0.1:0").await.expect("client udp");
    let mut datagram = vec![0, 0, 0, 1];
    match echo_addr.ip() {
        std::net::IpAddr::V4(ip) => datagram.extend_from_slice(&ip.octets()),
        std::net::IpAddr::V6(_) => panic!("expected ipv4"),
    }
    datagram.extend_from_slice(&echo_addr.port().to_be_bytes());
    datagram.extend_from_slice(b"ping");
    client_udp
        .send_to(&datagram, udp_proxy_addr)
        .await
        .expect("send datagram");

    let mut buffer = [0u8; 1024];
    let (read, _) = tokio::time::timeout(Duration::from_secs(5), client_udp.recv_from(&mut buffer))
        .await
        .expect("timeout")
        .expect("recv");
    // SOCKS5 UDP response header: RSV(2) | FRAG(1) | ATYP(1) | ADDR | PORT | DATA.
    assert!(read >= 4 + 4 + 2 + 4, "datagram: {:?}", &buffer[..read]);
    assert_eq!(&buffer[..3], &[0, 0, 0], "RSV/FRAG: {:?}", &buffer[..4]);
    assert_eq!(buffer[3], 1, "ATYP should be IPv4");
    assert!(
        buffer[..read].ends_with(b"ping"),
        "datagram: {:?}",
        &buffer[..read]
    );
    let _ = echo_task.await;
    server.close().expect("close");
}

#[tokio::test]
async fn socks5_udp_association_ignores_control_connection_bytes() {
    let echo = UdpSocket::bind("127.0.0.2:0").await.expect("udp echo");
    let echo_addr = echo.local_addr().expect("addr");
    let echo_task = tokio::spawn(async move {
        let mut buffer = [0u8; 1024];
        let (read, peer) = echo.recv_from(&mut buffer).await.expect("recv");
        echo.send_to(&buffer[..read], peer).await.expect("send");
    });

    let (mut server, port) = start_server();
    let mut client = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect");
    handshake(&mut client).await;
    client
        .write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
        .await
        .expect("udp associate");
    let mut reply = [0u8; 10];
    client.read_exact(&mut reply).await.expect("reply");
    let udp_proxy_addr = std::net::SocketAddr::from((
        [reply[4], reply[5], reply[6], reply[7]],
        u16::from_be_bytes([reply[8], reply[9]]),
    ));

    // A stray byte on the TCP control connection must not tear the relay
    // down (Go only stops on EOF/error).
    client.write_all(b"x").await.expect("stray byte");
    tokio::time::sleep(Duration::from_millis(100)).await;

    let client_udp = UdpSocket::bind("127.0.0.1:0").await.expect("client udp");
    let mut datagram = vec![0, 0, 0, 1];
    match echo_addr.ip() {
        std::net::IpAddr::V4(ip) => datagram.extend_from_slice(&ip.octets()),
        std::net::IpAddr::V6(_) => panic!("expected ipv4"),
    }
    datagram.extend_from_slice(&echo_addr.port().to_be_bytes());
    datagram.extend_from_slice(b"pong");
    client_udp
        .send_to(&datagram, udp_proxy_addr)
        .await
        .expect("send datagram");

    let mut buffer = [0u8; 1024];
    let (read, _) = tokio::time::timeout(Duration::from_secs(5), client_udp.recv_from(&mut buffer))
        .await
        .expect("timeout")
        .expect("recv");
    assert!(
        buffer[..read].ends_with(b"pong"),
        "datagram: {:?}",
        &buffer[..read]
    );
    let _ = echo_task.await;
    server.close().expect("close");
}

async fn expect_closed_without_bytes(client: &mut TcpStream) -> Vec<u8> {
    let mut received = Vec::new();
    let mut buffer = [0u8; 64];
    loop {
        match tokio::time::timeout(Duration::from_secs(2), client.read(&mut buffer)).await {
            Ok(Ok(0)) | Ok(Err(_)) => return received,
            Ok(Ok(read)) => received.extend_from_slice(&buffer[..read]),
            Err(_) => panic!("connection was not closed"),
        }
    }
}

#[tokio::test]
async fn socks5_unknown_command_sends_no_reply() {
    let (mut server, port) = start_server();
    let mut client = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect");
    handshake(&mut client).await;
    // CMD 0x09 is not CONNECT/BIND/UDP ASSOCIATE.
    client
        .write_all(&[5, 9, 0, 1, 127, 0, 0, 1, 0, 80])
        .await
        .expect("request");
    let received = expect_closed_without_bytes(&mut client).await;
    assert!(
        received.is_empty(),
        "unknown command must not get a reply: {received:?}"
    );
    server.close().expect("close");
}

#[tokio::test]
async fn socks5_no_acceptable_method_writes_zero_before_error() {
    let (mut server, port) = start_server();
    let mut client = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect");
    // Offer only username/password; Go still writes MethodNoAuth (0x00)
    // before reporting the failure.
    client.write_all(&[5, 1, 2]).await.expect("methods");
    let mut response = [0u8; 2];
    client
        .read_exact(&mut response)
        .await
        .expect("method reply");
    assert_eq!(response, [5, 0]);
    let received = expect_closed_without_bytes(&mut client).await;
    assert!(received.is_empty(), "unexpected bytes: {received:?}");
    server.close().expect("close");
}

#[tokio::test]
async fn socks5_zero_method_list_closes_without_reply() {
    let (mut server, port) = start_server();
    let mut client = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect");
    client.write_all(&[5, 0]).await.expect("zero methods");
    let received = expect_closed_without_bytes(&mut client).await;
    assert!(
        received.is_empty(),
        "zero-method list must not get a reply: {received:?}"
    );
    server.close().expect("close");
}

#[test]
fn socks5_address_display_brackets_ipv6() {
    use ua3f_server::socks5::Address;

    let address = Address {
        ip: Some("::1".parse().expect("ipv6")),
        domain: None,
        port: 8080,
    };
    assert_eq!(address.to_string(), "[::1]:8080");

    // Go's `net.IP.String` unmaps IPv4-mapped IPv6 addresses.
    let mapped = Address {
        ip: Some("::ffff:127.0.0.1".parse().expect("mapped ipv6")),
        domain: None,
        port: 8080,
    };
    assert_eq!(mapped.to_string(), "127.0.0.1:8080");
}
