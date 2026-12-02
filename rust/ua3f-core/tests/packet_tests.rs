//! Port of `internal/common` tests for packets, frames and wire helpers.

use std::net::Ipv4Addr;

use ua3f_core::common::wire::{self, EthernetHeader, Ipv4Header, TcpHeader, ETHERTYPE_IPV4};
use ua3f_core::common::{FragmentConfig, Frame, NfAttribute, Packet, PacketError};

fn tcp_header(seq: u32, flags: u8) -> TcpHeader {
    TcpHeader {
        src_port: 12345,
        dst_port: 443,
        seq,
        ack: 0,
        data_offset: 5,
        ns: false,
        flags,
        window: 65535,
        checksum: 0,
        urgent: 0,
        options: Vec::new(),
    }
}

fn ipv4_header() -> Ipv4Header {
    Ipv4Header {
        version: 4,
        ihl: 5,
        tos: 0,
        total_length: 0,
        identification: 1,
        flags_fragment: 0x4000,
        ttl: 64,
        protocol: wire::PROTO_TCP,
        checksum: 0,
        src: Ipv4Addr::new(10, 0, 0, 1),
        dst: Ipv4Addr::new(10, 0, 0, 2),
        options: Vec::new(),
    }
}

fn ipv6_header() -> wire::Ipv6Header {
    wire::Ipv6Header {
        version: 6,
        traffic_class: 0,
        flow_label: 0,
        payload_length: 0,
        next_header: wire::PROTO_TCP,
        hop_limit: 64,
        src: "2001:db8::1".parse().unwrap(),
        dst: "2001:db8::2".parse().unwrap(),
    }
}

fn build_ipv4_packet(payload: &[u8], seq: u32) -> Vec<u8> {
    wire::encode_ip_tcp(
        Some(&ipv4_header()),
        None,
        &tcp_header(seq, TcpHeader::ACK),
        payload,
    )
    .unwrap()
}

fn build_ipv6_packet(payload: &[u8], seq: u32) -> Vec<u8> {
    wire::encode_ip_tcp(
        None,
        Some(&ipv6_header()),
        &tcp_header(seq, TcpHeader::ACK),
        payload,
    )
    .unwrap()
}

fn build_frame(payload: &[u8], seq: u32, flags: u8) -> Vec<u8> {
    let ethernet = EthernetHeader {
        dst: [1, 2, 3, 4, 5, 6],
        src: [6, 5, 4, 3, 2, 1],
        ethertype: ETHERTYPE_IPV4,
    };
    let mut bytes = ethernet.to_bytes();
    bytes.extend_from_slice(
        &wire::encode_ip_tcp(
            Some(&ipv4_header()),
            None,
            &tcp_header(seq, flags),
            payload,
        )
        .unwrap(),
    );
    bytes
}

fn netlink_attribute(attribute_type: u16, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&((4 + data.len()) as u16).to_ne_bytes());
    out.extend_from_slice(&attribute_type.to_ne_bytes());
    out.extend_from_slice(data);
    while out.len() % 4 != 0 {
        out.push(0);
    }
    out
}

#[test]
fn test_packet_parse_ipv4() {
    let bytes = build_ipv4_packet(b"hello", 1000);
    let packet = Packet::new(NfAttribute::new(bytes.clone())).unwrap();

    assert_eq!(packet.src_addr, "10.0.0.1:12345");
    assert_eq!(packet.dst_addr, "10.0.0.2:443");
    assert_eq!(packet.payload, b"hello");
    assert!(!packet.is_ipv6);
    assert_eq!(packet.dst_ip.to_string(), "10.0.0.2");
}

#[test]
fn test_packet_serialize_roundtrip() {
    let bytes = build_ipv4_packet(b"payload", 42);
    let packet = Packet::new(NfAttribute::new(bytes.clone())).unwrap();
    assert_eq!(packet.serialize().unwrap(), bytes);
}

#[test]
fn test_packet_serialize_with_desync() {
    let bytes = build_ipv4_packet(b"abcdef", 1000);
    let mut packet = Packet::new(NfAttribute::new(bytes)).unwrap();

    let serialized = packet.serialize_with_desync().unwrap();
    assert_eq!(packet.tcp.seq, 1003);
    assert_eq!(packet.payload, b"def");

    let reparsed = Packet::new(NfAttribute::new(serialized)).unwrap();
    assert_eq!(reparsed.tcp.seq, 1003);
    assert_eq!(reparsed.payload, b"def");
}

#[test]
fn test_packet_serialize_with_desync_short_payload() {
    let bytes = build_ipv4_packet(b"x", 7);
    let mut packet = Packet::new(NfAttribute::new(bytes)).unwrap();
    packet.serialize_with_desync().unwrap();
    assert_eq!(packet.tcp.seq, 7);
    assert_eq!(packet.payload, b"x");
}

#[test]
fn test_packet_ipv6_roundtrip() {
    let bytes = build_ipv6_packet(b"v6", 5);
    let packet = Packet::new(NfAttribute::new(bytes.clone())).unwrap();
    assert!(packet.is_ipv6);
    assert_eq!(packet.src_addr, "2001:db8::1:12345");
    assert_eq!(packet.dst_addr, "2001:db8::2:443");
    assert_eq!(packet.serialize().unwrap(), bytes);
}

#[test]
fn test_packet_errors() {
    assert!(matches!(
        Packet::new(NfAttribute::new(Vec::new())),
        Err(PacketError::Empty)
    ));

    let mut bad_version = build_ipv4_packet(b"", 0);
    bad_version[0] = 0x50;
    assert!(matches!(
        Packet::new(NfAttribute::new(bad_version)),
        Err(PacketError::Wire(_))
    ));

    let mut bad_protocol = build_ipv4_packet(b"", 0);
    bad_protocol[9] = 17;
    assert!(matches!(
        Packet::new(NfAttribute::new(bad_protocol)),
        Err(PacketError::Wire(_))
    ));
}

#[test]
fn test_get_ct_mark_and_id() {
    let mut ct = Vec::new();
    ct.extend_from_slice(&netlink_attribute(8, &[0x01, 0x02, 0x03, 0x04]));
    ct.extend_from_slice(&netlink_attribute(12, &[0, 0, 0, 9]));

    let attribute = NfAttribute::new(build_ipv4_packet(b"", 0)).with_ct(ct);
    let packet = Packet::new(attribute).unwrap();
    assert_eq!(packet.get_ct_mark(), Some(0x0102_0304));
    assert_eq!(packet.get_ct_id(), Some(9));
}

#[test]
fn test_get_ct_mark_missing() {
    let packet = Packet::new(NfAttribute::new(build_ipv4_packet(b"", 0))).unwrap();
    assert_eq!(packet.get_ct_mark(), None);
    assert_eq!(packet.get_ct_id(), None);

    let mut ct = Vec::new();
    ct.extend_from_slice(&netlink_attribute(1, &[0, 0, 0, 1]));
    let packet = Packet::new(
        NfAttribute::new(build_ipv4_packet(b"", 0)).with_ct(ct),
    )
    .unwrap();
    assert_eq!(packet.get_ct_mark(), None);
}

#[test]
fn test_frame_parse_and_serialize() {
    let bytes = build_frame(b"frame-payload", 77, TcpHeader::ACK);
    let frame = Frame::new(NfAttribute::new(bytes.clone())).unwrap();

    assert_eq!(frame.src_addr, "10.0.0.1:12345");
    assert_eq!(frame.dst_addr, "10.0.0.2:443");
    assert_eq!(frame.payload, b"frame-payload");
    assert!(!frame.is_ipv6);
    assert_eq!(frame.serialize().unwrap(), bytes);
}

#[test]
fn test_frame_fragments_split_payload() {
    let bytes = build_frame(b"abcdefgh", 500, TcpHeader::ACK);
    let frame = Frame::new(NfAttribute::new(bytes)).unwrap();

    let fragments = frame
        .serialize_fragments(&FragmentConfig {
            enable: true,
            out_of_order: false,
            fragment_size: 4,
            min_fragments: 0,
            first_fragment_size: 2,
        })
        .unwrap();

    assert_eq!(fragments.len(), 3);
    let mut payload = Vec::new();
    let mut seqs = Vec::new();
    for fragment in &fragments {
        let parsed = Frame::new(NfAttribute::new(fragment.clone())).unwrap();
        payload.extend_from_slice(&parsed.payload);
        seqs.push(parsed.tcp.seq);
    }
    assert_eq!(payload, b"abcdefgh");
    assert_eq!(seqs, vec![500, 502, 506]);
}

#[test]
fn test_frame_fragments_disabled() {
    let bytes = build_frame(b"abcdefgh", 500, TcpHeader::ACK);
    let frame = Frame::new(NfAttribute::new(bytes.clone())).unwrap();

    let fragments = frame
        .serialize_fragments(&FragmentConfig {
            enable: false,
            ..FragmentConfig::default()
        })
        .unwrap();
    assert_eq!(fragments.len(), 1);
    assert_eq!(fragments[0], bytes);
}

#[test]
fn test_frame_fragments_fin_is_single_frame() {
    let bytes = build_frame(b"abcdefgh", 500, TcpHeader::FIN | TcpHeader::ACK);
    let frame = Frame::new(NfAttribute::new(bytes.clone())).unwrap();

    let fragments = frame
        .serialize_fragments(&FragmentConfig {
            enable: true,
            ..FragmentConfig::default()
        })
        .unwrap();
    assert_eq!(fragments.len(), 1);
    assert_eq!(fragments[0], bytes);
}

#[test]
fn test_frame_serialize_with_fragment_default() {
    let bytes = build_frame(b"abcdefgh", 500, TcpHeader::ACK);
    let frame = Frame::new(NfAttribute::new(bytes)).unwrap();
    let serialized = frame.serialize_with_fragment().unwrap();

    let reparsed = Frame::new(NfAttribute::new(serialized)).unwrap();
    assert_eq!(reparsed.payload, b"abcdefgh");
}
