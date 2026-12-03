//! Port of `internal/common/packet.go`: a decoded NFQUEUE layer-3 packet
//! (IPv4/IPv6 + TCP) that can be rewritten and serialized back.
//!
//! IPv6 Hop-by-Hop handling is a deliberate RFC-correct superset of gopacket
//! v1.1.19. For ordinary valid HBH+TCP packets (with valid PadN options) the
//! wire output matches gopacket's: the fixed header's next-header is Hop-by-Hop,
//! the payload length includes the extension header, and the extension's own
//! next-header is TCP. For a few edge vectors Rust is intentionally more
//! permissive/RFC-correct where gopacket errors or behaves differently:
//! a Pad1-only HBH header is serialized here while gopacket v1.1.19 rejects it
//! (Pad1 padding/length), and the RFC 2675 jumbogram form is decoded here while
//! gopacket's jumbo decode leaves the HBH in `Payload` so its TCP decode fails
//! (gopacket can serialize a synthetic jumbo packet, but Go UA3F never reaches
//! that path from this wire form). A
//! synthetic HBH layer whose next-header is UDP while a TCP segment follows is
//! rewritten to TCP here, while gopacket writes the layer's next-header
//! verbatim; that combination is unreachable from a normal decode because
//! neither implementation parses TCP when HBH says UDP. On gopacket decode
//! errors Go UA3F returns the error and the NFQUEUE worker accepts the packet
//! unchanged, so those packets are not rewritten there.

use std::net::IpAddr;

use thiserror::Error;

use super::wire::{self, Ipv4Header, Ipv6Header, TcpHeader, WireError};

/// IPv6 Hop-by-Hop Jumbo Payload option type (RFC 2675).
const IPV6_HOP_BY_HOP_JUMBO: u8 = 0xC2;
/// IPv4 `More Fragments` flag in the raw flags/fragment field.
const IPV4_MORE_FRAGMENTS: u16 = 0x2000;
/// IPv4 fragment-offset mask in the raw flags/fragment field.
const IPV4_FRAGMENT_OFFSET: u16 = 0x1FFF;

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

/// A zero-value TCP layer, used when the packet has no decodable TCP segment
/// (gopacket leaves the pre-allocated layer untouched with
/// `IgnoreUnsupported`).
pub(crate) fn zero_tcp_header() -> TcpHeader {
    TcpHeader {
        src_port: 0,
        dst_port: 0,
        seq: 0,
        ack: 0,
        data_offset: 0,
        ns: false,
        flags: 0,
        window: 0,
        checksum: 0,
        urgent: 0,
        options: Vec::new(),
    }
}

/// The decoded network layer shared by [`Packet`] and [`Frame`].
pub(crate) struct IpLayer {
    pub(crate) ipv4: Option<Ipv4Header>,
    pub(crate) ipv6: Option<Ipv6Header>,
    pub(crate) is_ipv6: bool,
    pub(crate) src_ip: IpAddr,
    pub(crate) dst_ip: IpAddr,
    /// Offset of the transport header from the start of the IP packet.
    pub(crate) transport_offset: usize,
    /// End of the IP payload: the declared IP length capped at the available
    /// bytes (so Ethernet padding and trailing bytes are excluded).
    pub(crate) payload_end: usize,
    /// Next header after consuming an IPv6 Hop-by-Hop extension.
    pub(crate) next_header: u8,
    /// Raw IPv6 Hop-by-Hop header bytes, including the next-header byte.
    /// gopacket keeps this layer on the decoded `IPv6` layer and serializes it
    /// again, so it must survive decoding.
    pub(crate) hop_by_hop: Option<Vec<u8>>,
    /// IPv4 packet with `MF` set or a non-zero fragment offset.
    pub(crate) fragmented: bool,
}

/// Decodes the IPv4/IPv6 header and any IPv6 Hop-by-Hop extension.
///
/// This mirrors the parts of gopacket's decoders that determine the transport
/// offset and the end of the IP payload. Malformed headers are errors (like
/// gopacket without `IgnoreUnsupported`), while non-TCP next headers are left
/// to the caller.
pub(crate) fn decode_ip_layer(data: &[u8]) -> Result<IpLayer, PacketError> {
    if data.is_empty() {
        return Err(PacketError::Empty);
    }

    let version = (data[0] >> 4) & 0x0F;
    match version {
        4 => {
            let ipv4 = Ipv4Header::parse(data)?;
            validate_ipv4_options(&ipv4.options)?;

            // gopacket treats a zero total length (TSO) as the available size.
            let total_length = if ipv4.total_length == 0 {
                data.len()
            } else {
                ipv4.total_length as usize
            };
            if total_length < Ipv4Header::MIN_LEN {
                return Err(WireError::InvalidHeaderLength(total_length).into());
            }
            if ipv4.header_len() > total_length {
                return Err(WireError::InvalidHeaderLength(ipv4.header_len()).into());
            }

            let payload_end = total_length.min(data.len());
            let fragmented = ipv4.flags_fragment & IPV4_MORE_FRAGMENTS != 0
                || ipv4.flags_fragment & IPV4_FRAGMENT_OFFSET != 0;
            Ok(IpLayer {
                src_ip: IpAddr::V4(ipv4.src),
                dst_ip: IpAddr::V4(ipv4.dst),
                transport_offset: ipv4.header_len(),
                next_header: ipv4.protocol,
                ipv4: Some(ipv4),
                ipv6: None,
                is_ipv6: false,
                payload_end,
                hop_by_hop: None,
                fragmented,
            })
        }
        6 => {
            let ipv6 = Ipv6Header::parse(data)?;
            let mut next_header = ipv6.next_header;
            let mut transport_offset = Ipv6Header::LEN;
            let mut payload_end = Ipv6Header::LEN + ipv6.payload_length as usize;
            let mut hop_by_hop = None;

            if next_header == wire::PROTO_HOP_BY_HOP {
                let hop = parse_hop_by_hop(&data[Ipv6Header::LEN..])?;
                transport_offset += hop.actual_length;
                next_header = hop.next_header;

                if ipv6.payload_length != 0 && (ipv6.payload_length as usize) < hop.actual_length {
                    return Err(WireError::InvalidHeaderLength(ipv6.payload_length as usize).into());
                }

                match (ipv6.payload_length, hop.jumbo_length) {
                    (0, Some(jumbo_length)) => {
                        payload_end = Ipv6Header::LEN + jumbo_length as usize;
                    }
                    (0, None) => {
                        return Err(WireError::InvalidHeaderLength(0).into());
                    }
                    (_, Some(_)) => {
                        return Err(
                            WireError::InvalidHeaderLength(ipv6.payload_length as usize).into()
                        );
                    }
                    (length, None) => {
                        // The IPv6 payload length includes the Hop-by-Hop
                        // header itself (RFC 8200), so it covers the whole
                        // declared payload.
                        payload_end = Ipv6Header::LEN + length as usize;
                    }
                }
                hop_by_hop = Some(hop.raw);
            } else if ipv6.payload_length == 0 {
                return Err(WireError::InvalidHeaderLength(0).into());
            }

            Ok(IpLayer {
                src_ip: IpAddr::V6(ipv6.src),
                dst_ip: IpAddr::V6(ipv6.dst),
                transport_offset,
                next_header,
                ipv4: None,
                ipv6: Some(ipv6),
                is_ipv6: true,
                payload_end: payload_end.min(data.len()),
                hop_by_hop,
                fragmented: false,
            })
        }
        other => Err(PacketError::Wire(WireError::UnsupportedVersion(other))),
    }
}

/// Validates IPv4 options the way gopacket's `IPv4.DecodeFromBytes` does.
fn validate_ipv4_options(mut data: &[u8]) -> Result<(), PacketError> {
    while !data.is_empty() {
        match data[0] {
            0 => return Ok(()),
            1 => data = &data[1..],
            _ => {
                if data.len() < 2 {
                    return Err(WireError::TooShort {
                        need: 2,
                        have: data.len(),
                    }
                    .into());
                }
                let option_length = data[1] as usize;
                if option_length <= 2 {
                    return Err(WireError::InvalidHeaderLength(option_length).into());
                }
                if option_length > data.len() {
                    return Err(WireError::TooShort {
                        need: option_length,
                        have: data.len(),
                    }
                    .into());
                }
                data = &data[option_length..];
            }
        }
    }
    Ok(())
}

struct HopByHop {
    /// Raw bytes, including the next-header byte and the header length.
    raw: Vec<u8>,
    actual_length: usize,
    next_header: u8,
    jumbo_length: Option<u32>,
}

/// Decodes an IPv6 Hop-by-Hop header, including the RFC 2675 jumbo option.
fn parse_hop_by_hop(data: &[u8]) -> Result<HopByHop, PacketError> {
    if data.len() < 2 {
        return Err(WireError::TooShort {
            need: 2,
            have: data.len(),
        }
        .into());
    }
    let actual_length = (data[1] as usize + 1) * 8;
    if data.len() < actual_length {
        return Err(WireError::TooShort {
            need: actual_length,
            have: data.len(),
        }
        .into());
    }

    let mut jumbo_length = None;
    let mut offset = 2;
    while offset < actual_length {
        if data[offset] == 0 {
            offset += 1;
            continue;
        }
        if offset + 2 > data.len() {
            return Err(WireError::TooShort {
                need: offset + 2,
                have: data.len(),
            }
            .into());
        }
        let option_length = data[offset + 1] as usize;
        let actual_option_length = option_length + 2;
        if offset + actual_option_length > data.len() {
            return Err(WireError::TooShort {
                need: offset + actual_option_length,
                have: data.len(),
            }
            .into());
        }
        if data[offset] == IPV6_HOP_BY_HOP_JUMBO {
            if option_length != 4 {
                return Err(WireError::InvalidHeaderLength(option_length).into());
            }
            let length = u32::from_be_bytes([
                data[offset + 2],
                data[offset + 3],
                data[offset + 4],
                data[offset + 5],
            ]);
            if length <= u32::from(u16::MAX) {
                return Err(WireError::InvalidHeaderLength(length as usize).into());
            }
            jumbo_length = Some(length);
        }
        offset += actual_option_length;
    }

    Ok(HopByHop {
        raw: data[..actual_length].to_vec(),
        actual_length,
        next_header: data[0],
        jumbo_length,
    })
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
    /// Raw IPv6 Hop-by-Hop header bytes retained from decoding. gopacket's
    /// `IPv6` layer keeps this header and serializes it again; see the module
    /// docs for the deliberate RFC-correct deviations on malformed/Pad1-only
    /// and jumbogram inputs.
    pub hop_by_hop: Option<Vec<u8>>,
    /// TCP payload.
    pub payload: Vec<u8>,
}

impl Packet {
    /// Decodes a raw IP packet (`NewPacket`).
    ///
    /// Like gopacket's `DecodingLayerParser` with `IgnoreUnsupported = true`,
    /// non-TCP packets and unsupported IPv6 extension headers succeed with a
    /// zero-value TCP layer; the caller can still inspect the IP layer and run
    /// the mark/cache logic. Malformed headers remain errors.
    pub fn new(attribute: NfAttribute) -> Result<Self, PacketError> {
        let data = &attribute.payload;
        let ip = decode_ip_layer(data)?;

        let mut tcp = zero_tcp_header();
        let mut payload = Vec::new();
        if ip.next_header == wire::PROTO_TCP
            && !ip.fragmented
            && ip.transport_offset < ip.payload_end
        {
            tcp = TcpHeader::parse(&data[ip.transport_offset..ip.payload_end])?;
            let payload_offset = ip.transport_offset + tcp.header_len();
            if payload_offset <= ip.payload_end {
                payload = data[payload_offset..ip.payload_end].to_vec();
            }
        }

        let src_addr = format!("{}:{}", ip.src_ip, tcp.src_port);
        let dst_addr = format!("{}:{}", ip.dst_ip, tcp.dst_port);

        Ok(Self {
            attribute,
            ipv4: ip.ipv4,
            ipv6: ip.ipv6,
            tcp,
            src_addr,
            dst_addr,
            dst_ip: ip.dst_ip,
            is_ipv6: ip.is_ipv6,
            hop_by_hop: ip.hop_by_hop,
            payload,
        })
    }

    /// Serializes the packet back to bytes (`Serialize`), fixing lengths and
    /// checksums.
    pub fn serialize(&self) -> Result<Vec<u8>, WireError> {
        wire::encode_ip_tcp_with_hop_by_hop(
            self.ipv4.as_ref(),
            self.ipv6.as_ref(),
            &self.tcp,
            &self.payload,
            self.hop_by_hop.as_deref(),
        )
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
