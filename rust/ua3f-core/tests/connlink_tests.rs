//! Tests for the ported `common.ConnLink` (copy loops, sniff signal, cookies).

use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use ua3f_core::common::connlink::{ConnLink, TcpConn};

async fn tcp_pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let connect = tokio::spawn(async move { TcpStream::connect(address).await.unwrap() });
    let (accepted, _) = listener.accept().await.unwrap();
    let client = connect.await.unwrap();
    (client, accepted)
}

#[tokio::test]
async fn test_copy_lr_forwards_bytes() {
    let (l_side, mut l_peer) = tcp_pair().await;
    let (r_side, mut r_peer) = tcp_pair().await;

    let mut link = ConnLink::new();
    link.attach_l(TcpConn::new(l_side).unwrap()).unwrap();
    link.attach_r(TcpConn::new(r_side).unwrap()).unwrap();

    let handle = tokio::spawn(async move { link.copy_lr().await });
    l_peer.write_all(b"hello world").await.unwrap();
    let mut buffer = vec![0u8; 11];
    r_peer.read_exact(&mut buffer).await.unwrap();
    assert_eq!(&buffer, b"hello world");

    drop(l_peer);
    let copied = handle.await.unwrap().unwrap();
    assert_eq!(copied, 11);
}

#[tokio::test]
async fn test_copy_rl_forwards_bytes() {
    let (l_side, mut l_peer) = tcp_pair().await;
    let (r_side, mut r_peer) = tcp_pair().await;

    let mut link = ConnLink::new();
    link.attach_l(TcpConn::new(l_side).unwrap()).unwrap();
    link.attach_r(TcpConn::new(r_side).unwrap()).unwrap();

    let handle = tokio::spawn(async move { link.copy_rl().await });
    r_peer.write_all(b"response").await.unwrap();
    let mut buffer = vec![0u8; 8];
    l_peer.read_exact(&mut buffer).await.unwrap();
    assert_eq!(&buffer, b"response");

    drop(r_peer);
    let copied = handle.await.unwrap().unwrap();
    assert_eq!(copied, 8);
}

#[tokio::test]
async fn test_socket_cookie_is_cached() {
    let (side, _peer) = tcp_pair().await;
    let mut link = ConnLink::new();
    link.attach_l(TcpConn::new(side).unwrap()).unwrap();

    let cookie = link.l_socookie().expect("SO_COOKIE should be supported");
    assert_eq!(link.l_socookie().unwrap(), cookie);
    assert!(link.r_socookie().is_err());
}

#[tokio::test]
async fn test_sniff_signal() {
    let link = ConnLink::with_sniff();
    let signaller = &link;
    tokio::join!(
        async {
            tokio::time::sleep(Duration::from_millis(10)).await;
            signaller.done_sniff();
            signaller.done_sniff();
        },
        async {
            tokio::time::timeout(Duration::from_secs(1), link.wait_sniff_done())
                .await
                .expect("sniff signal should arrive");
        }
    );
}

#[tokio::test]
async fn test_sniff_without_channel_returns_immediately() {
    let link = ConnLink::new();
    tokio::time::timeout(Duration::from_millis(100), link.wait_sniff_done())
        .await
        .expect("no channel means nothing to wait for");
}

#[tokio::test]
async fn test_address_and_fd_accessors() {
    let mut link = ConnLink::new();
    assert!(link.l_fd().is_err());
    assert!(link.r_fd().is_err());
    assert_eq!(link.l_ip(), "");
    assert_eq!(link.r_port(), "");

    let (side, _peer) = tcp_pair().await;
    link.attach_l(TcpConn::new(side).unwrap()).unwrap();
    assert_eq!(link.l_ip(), "127.0.0.1");
    assert!(link.l_port().parse::<u16>().unwrap() > 0);
    assert!(link.l_fd().unwrap() > 0);
}

#[tokio::test]
async fn test_close_drops_streams() {
    let (side, _peer) = tcp_pair().await;
    let mut link = ConnLink::new();
    link.attach_l(TcpConn::new(side).unwrap()).unwrap();
    link.close();
    assert!(link.l_conn.is_none());
    assert!(link.r_conn.is_none());
}
