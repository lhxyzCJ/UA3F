//! Minimal IPv4/IPv6/TCP/Ethernet parsing and serialization.
//!
//! Ported from the `gopacket` usage in `internal/common/packet.go` and
//! `internal/common/frame.go`. Only the layer combinations UA3F needs are
//! supported: Ethernet → IPv4/IPv6 → TCP.

use std::net::{Ipv4Addr, Ipv6Addr};

use thiserror::Error;

/// IP protocol number for TCP.
pub const PROTO_TCP: u8 = 6;
/// IPv6 next-header value for Hop-by-Hop options.
pub const PROTO_HOP_BY_HOP: u8 = 0;
/// IPv6 Hop-by-Hop Jumbo Payload option type (RFC 2675).
const IPV6_HOP_BY_HOP_JUMBO: u8 = 0xC2;
/// Ethernet type for IPv4.
pub const ETHERTYPE_IPV4: u16 = 0x0800;
/// Ethernet type for IPv6.
pub const ETHERTYPE_IPV6: u16 = 0x86DD;

/// Errors produced while decoding or encoding packets.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum WireError {
    #[error("packet too short: need {need} bytes, have {have}")]
    TooShort { need: usize, have: usize },

    #[error("unsupported IP version {0}")]
    UnsupportedVersion(u8),

    #[error("unsupported protocol {0} (only TCP is supported)")]
    UnsupportedProtocol(u8),

    #[error("invalid header length {0}")]
    InvalidHeaderLength(usize),

    #[error("IPv6 extension headers are not supported")]
    ExtensionHeaders,

    #[error("unsupported ethernet type 0x{0:04x}")]
    UnsupportedEtherType(u16),
}

/// Ethernet II header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EthernetHeader {
    pub dst: [u8; 6],
    pub src: [u8; 6],
    pub ethertype: u16,
}

impl EthernetHeader {
    pub const LEN: usize = 14;

    pub fn parse(data: &[u8]) -> Result<Self, WireError> {
        if data.len() < Self::LEN {
            return Err(WireError::TooShort {
                need: Self::LEN,
                have: data.len(),
            });
        }
        let mut dst = [0u8; 6];
        dst.copy_from_slice(&data[0..6]);
        let mut src = [0u8; 6];
        src.copy_from_slice(&data[6..12]);
        Ok(Self {
            dst,
            src,
            ethertype: u16::from_be_bytes([data[12], data[13]]),
        })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::LEN);
        out.extend_from_slice(&self.dst);
        out.extend_from_slice(&self.src);
        out.extend_from_slice(&self.ethertype.to_be_bytes());
        out
    }
}

/// IPv4 header, including any options.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ipv4Header {
    pub version: u8,
    pub ihl: u8,
    pub tos: u8,
    pub total_length: u16,
    pub identification: u16,
    pub flags_fragment: u16,
    pub ttl: u8,
    pub protocol: u8,
    pub checksum: u16,
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    pub options: Vec<u8>,
}

impl Ipv4Header {
    pub const MIN_LEN: usize = 20;

    pub fn parse(data: &[u8]) -> Result<Self, WireError> {
        if data.len() < Self::MIN_LEN {
            return Err(WireError::TooShort {
                need: Self::MIN_LEN,
                have: data.len(),
            });
        }
        let version = data[0] >> 4;
        if version != 4 {
            return Err(WireError::UnsupportedVersion(version));
        }
        let ihl = data[0] & 0x0F;
        let header_len = ihl as usize * 4;
        if header_len < Self::MIN_LEN || data.len() < header_len {
            return Err(WireError::InvalidHeaderLength(header_len));
        }
        Ok(Self {
            version,
            ihl,
            tos: data[1],
            total_length: u16::from_be_bytes([data[2], data[3]]),
            identification: u16::from_be_bytes([data[4], data[5]]),
            flags_fragment: u16::from_be_bytes([data[6], data[7]]),
            ttl: data[8],
            protocol: data[9],
            checksum: u16::from_be_bytes([data[10], data[11]]),
            src: Ipv4Addr::new(data[12], data[13], data[14], data[15]),
            dst: Ipv4Addr::new(data[16], data[17], data[18], data[19]),
            options: data[20..header_len].to_vec(),
        })
    }

    pub fn header_len(&self) -> usize {
        self.ihl as usize * 4
    }

    /// Serializes the header, computing the header checksum.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.header_len());
        out.push((self.version << 4) | (self.ihl & 0x0F));
        out.push(self.tos);
        out.extend_from_slice(&self.total_length.to_be_bytes());
        out.extend_from_slice(&self.identification.to_be_bytes());
        out.extend_from_slice(&self.flags_fragment.to_be_bytes());
        out.push(self.ttl);
        out.push(self.protocol);
        out.extend_from_slice(&[0, 0]); // checksum placeholder
        out.extend_from_slice(&self.src.octets());
        out.extend_from_slice(&self.dst.octets());
        out.extend_from_slice(&self.options);
        let checksum = ipv4_checksum(&out);
        out[10] = (checksum >> 8) as u8;
        out[11] = (checksum & 0xFF) as u8;
        out
    }
}

/// IPv6 fixed header (extension headers are not supported).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ipv6Header {
    pub version: u8,
    pub traffic_class: u8,
    pub flow_label: u32,
    pub payload_length: u16,
    pub next_header: u8,
    pub hop_limit: u8,
    pub src: Ipv6Addr,
    pub dst: Ipv6Addr,
}

impl Ipv6Header {
    pub const LEN: usize = 40;

    pub fn parse(data: &[u8]) -> Result<Self, WireError> {
        if data.len() < Self::LEN {
            return Err(WireError::TooShort {
                need: Self::LEN,
                have: data.len(),
            });
        }
        let version = data[0] >> 4;
        if version != 6 {
            return Err(WireError::UnsupportedVersion(version));
        }
        let mut src = [0u8; 16];
        src.copy_from_slice(&data[8..24]);
        let mut dst = [0u8; 16];
        dst.copy_from_slice(&data[24..40]);
        Ok(Self {
            version,
            traffic_class: ((data[0] & 0x0F) << 4) | (data[1] >> 4),
            flow_label: (((data[1] & 0x0F) as u32) << 16)
                | ((data[2] as u32) << 8)
                | data[3] as u32,
            payload_length: u16::from_be_bytes([data[4], data[5]]),
            next_header: data[6],
            hop_limit: data[7],
            src: Ipv6Addr::from(src),
            dst: Ipv6Addr::from(dst),
        })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::LEN);
        out.push(0x60 | ((self.traffic_class >> 4) & 0x0F));
        out.push(((self.traffic_class & 0x0F) << 4) | ((self.flow_label >> 16) as u8 & 0x0F));
        out.push((self.flow_label >> 8) as u8);
        out.push(self.flow_label as u8);
        out.extend_from_slice(&self.payload_length.to_be_bytes());
        out.push(self.next_header);
        out.push(self.hop_limit);
        out.extend_from_slice(&self.src.octets());
        out.extend_from_slice(&self.dst.octets());
        out
    }
}

/// TCP header, including any options.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpHeader {
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: u32,
    pub ack: u32,
    pub data_offset: u8,
    pub ns: bool,
    pub flags: u8,
    pub window: u16,
    pub checksum: u16,
    pub urgent: u16,
    pub options: Vec<u8>,
}

impl TcpHeader {
    pub const MIN_LEN: usize = 20;

    pub const FIN: u8 = 0x01;
    pub const SYN: u8 = 0x02;
    pub const RST: u8 = 0x04;
    pub const PSH: u8 = 0x08;
    pub const ACK: u8 = 0x10;
    pub const URG: u8 = 0x20;
    pub const ECE: u8 = 0x40;
    pub const CWR: u8 = 0x80;

    pub fn parse(data: &[u8]) -> Result<Self, WireError> {
        if data.len() < Self::MIN_LEN {
            return Err(WireError::TooShort {
                need: Self::MIN_LEN,
                have: data.len(),
            });
        }
        let data_offset = data[12] >> 4;
        let header_len = data_offset as usize * 4;
        if header_len < Self::MIN_LEN || data.len() < header_len {
            return Err(WireError::InvalidHeaderLength(header_len));
        }
        Ok(Self {
            src_port: u16::from_be_bytes([data[0], data[1]]),
            dst_port: u16::from_be_bytes([data[2], data[3]]),
            seq: u32::from_be_bytes([data[4], data[5], data[6], data[7]]),
            ack: u32::from_be_bytes([data[8], data[9], data[10], data[11]]),
            data_offset,
            ns: data[12] & 0x01 != 0,
            flags: data[13],
            window: u16::from_be_bytes([data[14], data[15]]),
            checksum: u16::from_be_bytes([data[16], data[17]]),
            urgent: u16::from_be_bytes([data[18], data[19]]),
            options: data[20..header_len].to_vec(),
        })
    }

    pub fn header_len(&self) -> usize {
        self.data_offset as usize * 4
    }

    /// Serializes the header with the checksum field left as stored.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.header_len());
        out.extend_from_slice(&self.src_port.to_be_bytes());
        out.extend_from_slice(&self.dst_port.to_be_bytes());
        out.extend_from_slice(&self.seq.to_be_bytes());
        out.extend_from_slice(&self.ack.to_be_bytes());
        out.push((self.data_offset << 4) | u8::from(self.ns));
        out.push(self.flags);
        out.extend_from_slice(&self.window.to_be_bytes());
        out.extend_from_slice(&self.checksum.to_be_bytes());
        out.extend_from_slice(&self.urgent.to_be_bytes());
        out.extend_from_slice(&self.options);
        out
    }
}

/// Internet checksum (RFC 1071) over an even-length or odd-length buffer.
pub fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    for chunk in data.chunks(2) {
        let word = if chunk.len() == 2 {
            u16::from_be_bytes([chunk[0], chunk[1]])
        } else {
            (chunk[0] as u16) << 8
        };
        sum += word as u32;
        while sum > 0xFFFF {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
    }
    !(sum as u16)
}

/// Checksum of an IPv4 header whose checksum field is zeroed.
pub fn ipv4_checksum(header: &[u8]) -> u16 {
    checksum(header)
}

/// TCP checksum with the IPv4 pseudo-header; `tcp_bytes` must have a zero
/// checksum field.
pub fn tcp_checksum_ipv4(src: Ipv4Addr, dst: Ipv4Addr, tcp_bytes: &[u8]) -> u16 {
    let mut pseudo = Vec::with_capacity(12 + tcp_bytes.len());
    pseudo.extend_from_slice(&src.octets());
    pseudo.extend_from_slice(&dst.octets());
    pseudo.push(0);
    pseudo.push(PROTO_TCP);
    pseudo.extend_from_slice(&(tcp_bytes.len() as u16).to_be_bytes());
    pseudo.extend_from_slice(tcp_bytes);
    checksum(&pseudo)
}

/// TCP checksum with the IPv6 pseudo-header; `tcp_bytes` must have a zero
/// checksum field.
pub fn tcp_checksum_ipv6(src: Ipv6Addr, dst: Ipv6Addr, tcp_bytes: &[u8]) -> u16 {
    let mut pseudo = Vec::with_capacity(40 + tcp_bytes.len());
    pseudo.extend_from_slice(&src.octets());
    pseudo.extend_from_slice(&dst.octets());
    pseudo.extend_from_slice(&(tcp_bytes.len() as u32).to_be_bytes());
    pseudo.extend_from_slice(&[0, 0, 0, PROTO_TCP]);
    pseudo.extend_from_slice(tcp_bytes);
    checksum(&pseudo)
}

/// Updates an existing RFC 2675 Jumbo Payload option in a raw IPv6
/// Hop-by-Hop header, mirroring gopacket's `setIPv6PayloadJumboLength`.
fn set_ipv6_jumbo_payload_length(header: &mut [u8], length: u32) {
    if header.len() < 8 {
        return;
    }
    let header_len = (header[1] as usize + 1) * 8;
    let mut offset = 2;
    while offset + 2 <= header_len && offset + 2 <= header.len() {
        let option_type = header[offset];
        if option_type == 0 {
            // Pad1.
            offset += 1;
            continue;
        }
        let option_len = header[offset + 1] as usize;
        let option_end = offset + 2 + option_len;
        if option_end > header.len() {
            return;
        }
        if option_type == IPV6_HOP_BY_HOP_JUMBO && option_len == 4 {
            header[offset + 2..option_end].copy_from_slice(&length.to_be_bytes());
            return;
        }
        offset = option_end;
    }
}

/// Serializes an IP header followed by a TCP header and payload, fixing lengths
/// and computing the IP and TCP checksums.
pub fn encode_ip_tcp(
    ipv4: Option<&Ipv4Header>,
    ipv6: Option<&Ipv6Header>,
    tcp: &TcpHeader,
    payload: &[u8],
) -> Result<Vec<u8>, WireError> {
    encode_ip_tcp_with_hop_by_hop(ipv4, ipv6, tcp, payload, None)
}

/// Serializes an IP header followed by a TCP header and payload, optionally
/// preserving an IPv6 Hop-by-Hop extension header.
///
/// Like gopacket's `IPv6.SerializeTo`, a preserved Hop-by-Hop header makes the
/// IPv6 fixed header's next-header `PROTO_HOP_BY_HOP`, is included in the IPv6
/// payload length, and precedes the TCP header. The extension header's own
/// next-header is rewritten to TCP because the caller is serializing a
/// (possibly rewritten) TCP segment. The TCP checksum still uses TCP as the
/// upper-layer protocol in the IPv6 pseudo-header.
pub fn encode_ip_tcp_with_hop_by_hop(
    ipv4: Option<&Ipv4Header>,
    ipv6: Option<&Ipv6Header>,
    tcp: &TcpHeader,
    payload: &[u8],
    hop_by_hop: Option<&[u8]>,
) -> Result<Vec<u8>, WireError> {
    let tcp_len = tcp.header_len() + payload.len();

    let mut tcp_header = tcp.clone();
    tcp_header.checksum = 0;
    let mut tcp_bytes = tcp_header.to_bytes();
    tcp_bytes.extend_from_slice(payload);

    match (ipv4, ipv6) {
        (Some(ipv4), None) => {
            let mut ip = ipv4.clone();
            ip.protocol = PROTO_TCP;
            ip.ihl = ((ip.options.len() + Ipv4Header::MIN_LEN) / 4) as u8;
            ip.total_length = (ip.header_len() + tcp_len) as u16;

            let checksum = tcp_checksum_ipv4(ip.src, ip.dst, &tcp_bytes);
            tcp_bytes[16..18].copy_from_slice(&checksum.to_be_bytes());

            let mut out = ip.to_bytes();
            out.extend_from_slice(&tcp_bytes);
            Ok(out)
        }
        (None, Some(ipv6)) => {
            let hop_by_hop = hop_by_hop.filter(|bytes| !bytes.is_empty());
            let extension_len = hop_by_hop.map_or(0, |bytes| bytes.len());
            let payload_len = extension_len + tcp_len;

            let mut ip = ipv6.clone();
            ip.next_header = if hop_by_hop.is_some() {
                PROTO_HOP_BY_HOP
            } else {
                PROTO_TCP
            };
            let mut extension = hop_by_hop.map(|bytes| {
                let mut extension = bytes.to_vec();
                extension[0] = PROTO_TCP;
                extension
            });
            if let Some(extension) = extension.as_mut() {
                if payload_len > usize::from(u16::MAX) {
                    // gopacket's `FixLengths` writes 0 into the fixed header
                    // and updates the RFC 2675 jumbo option.
                    ip.payload_length = 0;
                    set_ipv6_jumbo_payload_length(extension, payload_len as u32);
                } else {
                    ip.payload_length = payload_len as u16;
                }
            } else {
                ip.payload_length = tcp_len as u16;
            }

            let checksum = tcp_checksum_ipv6(ip.src, ip.dst, &tcp_bytes);
            tcp_bytes[16..18].copy_from_slice(&checksum.to_be_bytes());

            let mut out = ip.to_bytes();
            if let Some(extension) = extension {
                out.extend_from_slice(&extension);
            }
            out.extend_from_slice(&tcp_bytes);
            Ok(out)
        }
        _ => Err(WireError::UnsupportedVersion(0)),
    }
}
