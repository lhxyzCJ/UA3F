//! Port of `internal/common` tests for packets, frames and wire helpers.

use std::net::Ipv4Addr;

use ua3f_core::common::wire::{
    self, EthernetHeader, Ipv4Header, TcpHeader, ETHERTYPE_IPV4, ETHERTYPE_IPV6,
};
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
        &wire::encode_ip_tcp(Some(&ipv4_header()), None, &tcp_header(seq, flags), payload).unwrap(),
    );
    bytes
}

fn build_ipv6_hop_by_hop_frame(payload: &[u8], seq: u32) -> Vec<u8> {
    let ethernet = EthernetHeader {
        dst: [1, 2, 3, 4, 5, 6],
        src: [6, 5, 4, 3, 2, 1],
        ethertype: ETHERTYPE_IPV6,
    };
    // A valid 8-byte HBH header with one PadN option (type 1, length 4).
    let hop_by_hop = [wire::PROTO_TCP, 0, 1, 4, 0, 0, 0, 0];
    let mut bytes = ethernet.to_bytes();
    bytes.extend_from_slice(
        &wire::encode_ip_tcp_with_hop_by_hop(
            None,
            Some(&ipv6_header()),
            &tcp_header(seq, TcpHeader::ACK),
            payload,
            Some(&hop_by_hop),
        )
        .unwrap(),
    );
    bytes
}

fn build_ipv4_udp(payload: &[u8]) -> Vec<u8> {
    let mut header = ipv4_header();
    header.protocol = 17; // UDP
    header.total_length = (Ipv4Header::MIN_LEN + 8 + payload.len()) as u16;
    let mut bytes = header.to_bytes();
    bytes.extend_from_slice(&5353u16.to_be_bytes());
    bytes.extend_from_slice(&53u16.to_be_bytes());
    bytes.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    bytes.extend_from_slice(&0u16.to_be_bytes()); // checksum
    bytes.extend_from_slice(payload);
    bytes
}

fn build_ipv6_hop_by_hop_tcp(payload: &[u8]) -> Vec<u8> {
    let tcp = tcp_header(5, TcpHeader::ACK).to_bytes();
    let mut header = ipv6_header();
    header.next_header = 0; // Hop-by-Hop
    header.payload_length = (8 + tcp.len() + payload.len()) as u16;
    let mut bytes = header.to_bytes();
    bytes.extend_from_slice(&[wire::PROTO_TCP, 0, 0, 0, 0, 0, 0, 0]);
    bytes.extend_from_slice(&tcp);
    bytes.extend_from_slice(payload);
    bytes
}

fn build_ipv6_fragment(payload: &[u8]) -> Vec<u8> {
    let tcp = tcp_header(5, TcpHeader::ACK).to_bytes();
    let mut header = ipv6_header();
    header.next_header = 44; // Fragment
    header.payload_length = (8 + tcp.len() + payload.len()) as u16;
    let mut bytes = header.to_bytes();
    bytes.extend_from_slice(&[wire::PROTO_TCP, 0, 0, 0, 0, 0, 0, 1]);
    bytes.extend_from_slice(&tcp);
    bytes.extend_from_slice(payload);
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
fn test_packet_empty_and_bad_version() {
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
}

#[test]
fn test_packet_ipv4_udp_has_no_tcp_layer() {
    let bytes = build_ipv4_udp(b"dns-query");
    let packet = Packet::new(NfAttribute::new(bytes)).unwrap();

    assert!(!packet.is_ipv6);
    assert_eq!(packet.ipv4.as_ref().unwrap().protocol, 17);
    assert_eq!(packet.tcp.src_port, 0);
    assert_eq!(packet.tcp.dst_port, 0);
    assert_eq!(packet.tcp.data_offset, 0);
    assert!(packet.payload.is_empty());
    assert_eq!(packet.src_addr, "10.0.0.1:0");
    assert_eq!(packet.dst_addr, "10.0.0.2:0");
    assert_eq!(packet.dst_ip.to_string(), "10.0.0.2");
}

#[test]
fn test_packet_ipv6_hop_by_hop_tcp() {
    let bytes = build_ipv6_hop_by_hop_tcp(b"hello");
    let packet = Packet::new(NfAttribute::new(bytes)).unwrap();

    assert!(packet.is_ipv6);
    assert_eq!(packet.ipv6.as_ref().unwrap().next_header, 0);
    assert_eq!(packet.tcp.src_port, 12345);
    assert_eq!(packet.tcp.dst_port, 443);
    assert_eq!(packet.payload, b"hello");
    assert_eq!(packet.src_addr, "2001:db8::1:12345");
    assert_eq!(packet.dst_addr, "2001:db8::2:443");

    // Rust retains the Hop-by-Hop bytes and emits them before TCP, with the
    // fixed next-header set to Hop-by-Hop and the extension included in the
    // IPv6 payload length. For ordinary valid HBH+TCP packets (PadN options)
    // this matches gopacket's wire output. This vector, however, is Pad1-only:
    // gopacket v1.1.19's `IPv6HopByHop.SerializeTo` rejects it ("actual length
    // must be multiple of 8"), so Go UA3F returns the serialize error and the
    // packet is left unchanged. Emitting a valid HBH here is a deliberate
    // RFC-correct superset.
    let serialized = packet.serialize().unwrap();
    assert_eq!(serialized[6], wire::PROTO_HOP_BY_HOP);
    assert_eq!(
        u16::from_be_bytes([serialized[4], serialized[5]]) as usize,
        8 + TcpHeader::MIN_LEN + 5
    );
    assert_eq!(
        serialized.len(),
        wire::Ipv6Header::LEN + 8 + TcpHeader::MIN_LEN + 5
    );
    assert_eq!(
        &serialized[wire::Ipv6Header::LEN..wire::Ipv6Header::LEN + 8],
        &[wire::PROTO_TCP, 0, 0, 0, 0, 0, 0, 0]
    );

    let reparsed = Packet::new(NfAttribute::new(serialized)).unwrap();
    assert_eq!(reparsed.tcp.src_port, 12345);
    assert_eq!(reparsed.payload, b"hello");
}

#[test]
fn test_packet_ipv6_hop_by_hop_rewrites_the_extension_next_header_to_tcp() {
    let tcp = tcp_header(5, TcpHeader::ACK);
    let payload = b"hello";
    let original_options = [17u8, 0, 5, 2, 0, 0, 1, 0]; // Router Alert, next=UDP

    // The decoded Hop-by-Hop header claims UDP, so no TCP layer is parsed even
    // though a TCP segment follows. Emulate the state after a UA rewrite.
    //
    // gopacket writes the Hop-by-Hop layer's own next-header (UDP) verbatim;
    // Rust rewrites it to TCP to match the TCP segment being serialized. This
    // synthetic state is unreachable from a normal decode in either
    // implementation, so this is a deliberate RFC-correct superset rather than
    // a wire difference on valid traffic.
    let mut header = ipv6_header();
    header.next_header = wire::PROTO_HOP_BY_HOP;
    header.payload_length = (original_options.len() + tcp.header_len() + payload.len()) as u16;
    let mut bytes = header.to_bytes();
    bytes.extend_from_slice(&original_options);
    bytes.extend_from_slice(&tcp.to_bytes());
    bytes.extend_from_slice(payload);

    let mut packet = Packet::new(NfAttribute::new(bytes)).unwrap();
    assert_eq!(
        packet.hop_by_hop.as_deref(),
        Some(original_options.as_slice())
    );
    assert_eq!(packet.tcp.src_port, 0);

    packet.tcp = tcp_header(5, TcpHeader::ACK);
    packet.payload = payload.to_vec();
    let serialized = packet.serialize().unwrap();

    assert_eq!(serialized[6], wire::PROTO_HOP_BY_HOP);
    assert_eq!(
        serialized[wire::Ipv6Header::LEN],
        wire::PROTO_TCP,
        "the Hop-by-Hop next-header must be rewritten to TCP"
    );
    assert_eq!(
        &serialized[wire::Ipv6Header::LEN + 1..wire::Ipv6Header::LEN + 8],
        &original_options[1..]
    );
    assert_eq!(
        u16::from_be_bytes([serialized[4], serialized[5]]) as usize,
        original_options.len() + TcpHeader::MIN_LEN + payload.len()
    );
    assert_eq!(
        serialized.len(),
        wire::Ipv6Header::LEN + original_options.len() + TcpHeader::MIN_LEN + payload.len()
    );

    let reparsed = Packet::new(NfAttribute::new(serialized)).unwrap();
    assert_eq!(reparsed.tcp.src_port, 12345);
    assert_eq!(reparsed.payload, payload);
}

#[test]
fn test_packet_ipv6_hop_by_hop_jumbo_payload_length() {
    let payload = vec![0x5a; 65_515];
    let tcp = tcp_header(5, TcpHeader::ACK);
    let hbh_len = 8usize;
    let payload_len = hbh_len + tcp.header_len() + payload.len();
    assert!(payload_len > usize::from(u16::MAX));

    let mut header = ipv6_header();
    header.next_header = wire::PROTO_HOP_BY_HOP;
    header.payload_length = 0; // Jumbogram: real length is in the HBH option.
    let mut bytes = header.to_bytes();
    let mut hbh = [6u8, 0, 0xC2, 4, 0, 0, 0, 0];
    hbh[4..8].copy_from_slice(&(payload_len as u32).to_be_bytes());
    bytes.extend_from_slice(&hbh);
    bytes.extend_from_slice(&tcp.to_bytes());
    bytes.extend_from_slice(&payload);

    let packet = Packet::new(NfAttribute::new(bytes)).unwrap();
    assert_eq!(packet.hop_by_hop.as_deref(), Some(hbh.as_slice()));
    assert_eq!(packet.payload.len(), payload.len());

    // Rust writes IPv6 length 0 and puts the complete extension+TCP+payload
    // length in the Hop-by-Hop jumbo option. gopacket v1.1.19 cannot decode
    // this vector: its jumbo branch leaves the HBH in `Payload`, so the TCP
    // decode fails (gopacket can serialize a synthetic jumbo packet, but Go
    // UA3F never reaches that path). Go UA3F therefore returns the decode error
    // and the NFQUEUE worker accepts the packet unchanged; Rust's jumbogram
    // support is a deliberate RFC-correct superset.
    let serialized = packet.serialize().unwrap();
    assert_eq!(serialized[6], wire::PROTO_HOP_BY_HOP);
    assert_eq!(u16::from_be_bytes([serialized[4], serialized[5]]), 0);
    assert_eq!(
        u32::from_be_bytes(serialized[44..48].try_into().unwrap()),
        payload_len as u32
    );
    assert_eq!(serialized.len(), wire::Ipv6Header::LEN + payload_len);

    let reparsed = Packet::new(NfAttribute::new(serialized)).unwrap();
    assert_eq!(reparsed.tcp.src_port, 12345);
    assert_eq!(reparsed.payload, payload);
}

#[test]
fn test_packet_ipv6_fragment_has_no_tcp_layer() {
    let bytes = build_ipv6_fragment(b"hello");
    let packet = Packet::new(NfAttribute::new(bytes)).unwrap();

    assert!(packet.is_ipv6);
    assert_eq!(packet.ipv6.as_ref().unwrap().next_header, 44);
    assert_eq!(packet.tcp.src_port, 0);
    assert_eq!(packet.tcp.dst_port, 0);
    assert!(packet.payload.is_empty());
    assert_eq!(packet.src_addr, "2001:db8::1:0");
    assert_eq!(packet.dst_addr, "2001:db8::2:0");
}

#[test]
fn test_packet_malformed_headers() {
    let mut small_total_length = build_ipv4_packet(b"", 0);
    small_total_length[2..4].copy_from_slice(&19u16.to_be_bytes());
    assert!(matches!(
        Packet::new(NfAttribute::new(small_total_length)),
        Err(PacketError::Wire(_))
    ));

    let mut header_longer_than_total = build_ipv4_packet(b"", 0);
    header_longer_than_total[0] = 0x46; // IHL 6 (24-byte header)
    header_longer_than_total[20..24].fill(1); // valid one-byte NOP options
    header_longer_than_total[2..4].copy_from_slice(&20u16.to_be_bytes());
    assert!(matches!(
        Packet::new(NfAttribute::new(header_longer_than_total)),
        Err(PacketError::Wire(_))
    ));

    let mut truncated_tcp = build_ipv4_packet(b"", 0);
    truncated_tcp.truncate(Ipv4Header::MIN_LEN + 10);
    truncated_tcp[2..4].copy_from_slice(&((Ipv4Header::MIN_LEN + 10) as u16).to_be_bytes());
    assert!(matches!(
        Packet::new(NfAttribute::new(truncated_tcp)),
        Err(PacketError::Wire(_))
    ));

    let mut zero_ipv6_length = build_ipv6_packet(b"", 0);
    zero_ipv6_length[4..6].copy_from_slice(&0u16.to_be_bytes());
    assert!(matches!(
        Packet::new(NfAttribute::new(zero_ipv6_length)),
        Err(PacketError::Wire(_))
    ));

    let mut truncated_hop_by_hop = ipv6_header();
    truncated_hop_by_hop.next_header = 0;
    truncated_hop_by_hop.payload_length = 8;
    let mut bytes = truncated_hop_by_hop.to_bytes();
    bytes.extend_from_slice(&[wire::PROTO_TCP, 0, 0, 0]);
    assert!(matches!(
        Packet::new(NfAttribute::new(bytes)),
        Err(PacketError::Wire(_))
    ));
}

#[test]
fn test_packet_respects_ipv4_total_length() {
    let bytes = build_ipv4_packet(b"hello", 7);
    let mut padded = bytes.clone();
    padded.extend_from_slice(b"PADDING");

    let packet = Packet::new(NfAttribute::new(padded)).unwrap();
    assert_eq!(packet.payload, b"hello");
    // Serialization fixes the lengths/checksums and drops the trailing bytes.
    assert_eq!(packet.serialize().unwrap(), bytes);
}

#[test]
fn test_packet_respects_ipv6_payload_length() {
    let bytes = build_ipv6_packet(b"hello", 7);
    let mut padded = bytes.clone();
    padded.extend_from_slice(b"PADDING");
    let packet = Packet::new(NfAttribute::new(padded)).unwrap();
    assert_eq!(packet.payload, b"hello");
    assert_eq!(packet.serialize().unwrap(), bytes);
}

#[test]
fn test_packet_truncated_ip_payload_uses_available_bytes() {
    let bytes = build_ipv4_packet(b"hello", 7);
    let truncated = &bytes[..bytes.len() - 2];
    let packet = Packet::new(NfAttribute::new(truncated.to_vec())).unwrap();
    assert_eq!(packet.payload, b"hel");

    let bytes = build_ipv6_packet(b"hello", 7);
    let truncated = &bytes[..bytes.len() - 2];
    let packet = Packet::new(NfAttribute::new(truncated.to_vec())).unwrap();
    assert_eq!(packet.payload, b"hel");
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
    let packet = Packet::new(NfAttribute::new(build_ipv4_packet(b"", 0)).with_ct(ct)).unwrap();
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
fn test_frame_ipv6_hop_by_hop_roundtrip() {
    let payload = b"hbh-frame";
    let bytes = build_ipv6_hop_by_hop_frame(payload, 9);
    let frame = Frame::new(NfAttribute::new(bytes.clone())).unwrap();

    assert!(frame.is_ipv6);
    assert_eq!(frame.payload, payload);
    assert_eq!(
        frame.hop_by_hop.as_deref(),
        Some(&[wire::PROTO_TCP, 0, 1, 4, 0, 0, 0, 0][..])
    );

    let serialized = frame.serialize().unwrap();
    assert_eq!(serialized, bytes);

    let ip = &serialized[EthernetHeader::LEN..];
    assert_eq!(ip[6], wire::PROTO_HOP_BY_HOP);
    assert_eq!(
        u16::from_be_bytes([ip[4], ip[5]]) as usize,
        8 + TcpHeader::MIN_LEN + payload.len()
    );
    assert_eq!(ip[wire::Ipv6Header::LEN], wire::PROTO_TCP);

    let reparsed = Frame::new(NfAttribute::new(serialized)).unwrap();
    assert_eq!(reparsed.payload, payload);
    assert_eq!(reparsed.hop_by_hop, frame.hop_by_hop);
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

#[test]
fn test_frame_excludes_ethernet_padding() {
    let bytes = build_frame(b"frame-payload", 7, TcpHeader::ACK);
    let mut padded = bytes.clone();
    // Minimum-size Ethernet padding lives after the declared IP length.
    padded.extend_from_slice(&[0u8; 12]);

    let frame = Frame::new(NfAttribute::new(padded)).unwrap();
    assert_eq!(frame.payload, b"frame-payload");
    assert_eq!(frame.serialize().unwrap(), bytes);
}

#[test]
fn test_frame_truncated_ip_payload_uses_available_bytes() {
    let bytes = build_frame(b"hello", 7, TcpHeader::ACK);
    let truncated = &bytes[..bytes.len() - 2];
    let frame = Frame::new(NfAttribute::new(truncated.to_vec())).unwrap();
    assert_eq!(frame.payload, b"hel");
}
