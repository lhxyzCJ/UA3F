//! Port of `internal/common/packet.go`: a decoded NFQUEUE layer-3 packet
//! (IPv4/IPv6 + TCP) that can be rewritten and serialized back.

use std::net::IpAddr;

use thiserror::Error;

use super::wire::{self, Ipv4Header, Ipv6Header, TcpHeader, WireError};

/// Netfilter queue attribute subset UA3F needs (`nfq.Attribute`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NfAttribute {
    /// Raw IP packet payload.
    pub payload: Vec<u8>,
    /// Raw `CTA_*` attributes (`nfq.Attribute.Ct`).
    pub ct: Option<Vec<u8>>,
    /// Netfilter packet id, used for verdicts.
    pub packet_id: u32,
}

impl NfAttribute {
    pub fn new(payload: impl Into<Vec<u8>>) -> Self {
        Self {
            payload: payload.into(),
            ct: None,
            packet_id: 0,
        }
    }

    pub fn with_ct(mut self, ct: impl Into<Vec<u8>>) -> Self {
        self.ct = Some(ct.into());
        self
    }

    pub fn with_packet_id(mut self, packet_id: u32) -> Self {
        self.packet_id = packet_id;
        self
    }
}

/// Errors produced while decoding a packet.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum PacketError {
    #[error("empty packet")]
    Empty,

    #[error(transparent)]
    Wire(#[from] WireError),
}

/// Conntrack attribute type for the mark (`CTA_MARK`).
const CTA_MARK: u16 = 8;
/// Conntrack attribute type for the connection id (`CTA_ID`).
const CTA_ID: u16 = 12;

fn parse_netlink_attributes(data: &[u8]) -> Vec<(u16, &[u8])> {
    let mut attributes = Vec::new();
    let mut offset = 0usize;
    while offset + 4 <= data.len() {
        let length = u16::from_ne_bytes([data[offset], data[offset + 1]]) as usize;
        let attribute_type = u16::from_ne_bytes([data[offset + 2], data[offset + 3]]);
        if length < 4 || offset + length > data.len() {
            break;
        }
        attributes.push((attribute_type, &data[offset + 4..offset + length]));
        offset += (length + 3) & !3;
    }
    attributes
}

fn ct_attribute(ct: &Option<Vec<u8>>, wanted: u16) -> Option<u32> {
    let data = ct.as_ref()?;
    if data.is_empty() {
        return None;
    }
    for (attribute_type, value) in parse_netlink_attributes(data) {
        if attribute_type == wanted && value.len() >= 4 {
            return Some(u32::from_be_bytes([value[0], value[1], value[2], value[3]]));
        }
    }
    None
}

/// A decoded NFQUEUE packet (`common.Packet`).
#[derive(Debug, Clone)]
pub struct Packet {
    pub attribute: NfAttribute,
    pub ipv4: Option<Ipv4Header>,
    pub ipv6: Option<Ipv6Header>,
    pub tcp: TcpHeader,
    pub src_addr: String,
    pub dst_addr: String,
    pub dst_ip: IpAddr,
    pub is_ipv6: bool,
    /// TCP payload.
    pub payload: Vec<u8>,
}

impl Packet {
    /// Decodes a raw IP packet (`NewPacket`).
    pub fn new(attribute: NfAttribute) -> Result<Self, PacketError> {
        let data = &attribute.payload;
        if data.is_empty() {
            return Err(PacketError::Empty);
        }

        let version = (data[0] >> 4) & 0x0F;
        let (ipv4, ipv6, tcp_offset, is_ipv6, src_ip, dst_ip) = match version {
            4 => {
                let ipv4 = Ipv4Header::parse(data)?;
                if ipv4.protocol != wire::PROTO_TCP {
                    return Err(PacketError::Wire(WireError::UnsupportedProtocol(
                        ipv4.protocol,
                    )));
                }
                let tcp_offset = ipv4.header_len();
                (
                    Some(ipv4.clone()),
                    None,
                    tcp_offset,
                    false,
                    IpAddr::V4(ipv4.src),
                    IpAddr::V4(ipv4.dst),
                )
            }
            6 => {
                let ipv6 = Ipv6Header::parse(data)?;
                if ipv6.next_header != wire::PROTO_TCP {
                    return Err(PacketError::Wire(WireError::UnsupportedProtocol(
                        ipv6.next_header,
                    )));
                }
                (
                    None,
                    Some(ipv6.clone()),
                    Ipv6Header::LEN,
                    true,
                    IpAddr::V6(ipv6.src),
                    IpAddr::V6(ipv6.dst),
                )
            }
            other => return Err(PacketError::Wire(WireError::UnsupportedVersion(other))),
        };

        if tcp_offset > data.len() {
            return Err(PacketError::Wire(WireError::TooShort {
                need: tcp_offset,
                have: data.len(),
            }));
        }
        let tcp = TcpHeader::parse(&data[tcp_offset..])?;
        let payload_offset = tcp_offset + tcp.header_len();
        let payload = if payload_offset <= data.len() {
            data[payload_offset..].to_vec()
        } else {
            Vec::new()
        };

        let src_addr = format!("{}:{}", src_ip, tcp.src_port);
        let dst_addr = format!("{}:{}", dst_ip, tcp.dst_port);

        Ok(Self {
            attribute,
            ipv4,
            ipv6,
            tcp,
            src_addr,
            dst_addr,
            dst_ip,
            is_ipv6,
            payload,
        })
    }

    /// Serializes the packet back to bytes (`Serialize`), fixing lengths and
    /// checksums.
    pub fn serialize(&self) -> Result<Vec<u8>, WireError> {
        wire::encode_ip_tcp(self.ipv4.as_ref(), self.ipv6.as_ref(), &self.tcp, &self.payload)
    }

    /// Serializes the packet after dropping the first half of the TCP payload
    /// and advancing the sequence number (`SerializeWithDesync`).
    pub fn serialize_with_desync(&mut self) -> Result<Vec<u8>, WireError> {
        if self.payload.len() <= 1 {
            return self.serialize();
        }

        let split_point = self.payload.len() / 2;
        self.tcp.seq = self.tcp.seq.wrapping_add(split_point as u32);
        self.payload = self.payload[split_point..].to_vec();
        self.serialize()
    }

    /// Reads `CTA_MARK` from the conntrack attributes (`GetCtMark`).
    pub fn get_ct_mark(&self) -> Option<u32> {
        ct_attribute(&self.attribute.ct, CTA_MARK)
    }

    /// Reads `CTA_ID` from the conntrack attributes (`GetCtID`).
    pub fn get_ct_id(&self) -> Option<u32> {
        ct_attribute(&self.attribute.ct, CTA_ID)
    }
}
