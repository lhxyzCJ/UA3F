//! Port of `internal/common/frame.go`: a decoded NFQUEUE layer-2 Ethernet
//! frame (Ethernet + IPv4/IPv6 + TCP) with optional fragmentation.

use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use super::packet::{NfAttribute, PacketError};
use super::wire::{
    self, EthernetHeader, Ipv4Header, Ipv6Header, TcpHeader, WireError, ETHERTYPE_IPV4,
    ETHERTYPE_IPV6,
};

/// Fragmentation settings (`common.FragmentConfig`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FragmentConfig {
    /// Fragment payload size; 0/negative means derive it from `min_fragments`.
    pub fragment_size: i32,
    /// Minimum number of fragments; 0 means auto.
    pub min_fragments: i32,
    /// First fragment size; 0/negative means a random 1-5 bytes.
    pub first_fragment_size: i32,
    pub enable: bool,
    pub out_of_order: bool,
}

/// A decoded Ethernet frame (`common.Frame`).
#[derive(Debug, Clone)]
pub struct Frame {
    pub attribute: NfAttribute,
    pub ethernet: EthernetHeader,
    pub ipv4: Option<Ipv4Header>,
    pub ipv6: Option<Ipv6Header>,
    pub tcp: TcpHeader,
    pub src_addr: String,
    pub dst_addr: String,
    pub is_ipv6: bool,
    /// TCP payload.
    pub payload: Vec<u8>,
}

fn random_below(bound: u32) -> u32 {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos() as u64)
        .unwrap_or(0);
    let mut state = nanos ^ COUNTER.fetch_add(0x9E37_79B9_7F4A_7C15, Ordering::Relaxed);
    state ^= state >> 12;
    state ^= state << 25;
    state ^= state >> 27;
    let value = state.wrapping_mul(0x2545_F491_4F6C_DD1D);
    ((value >> 32) as u32) % bound.max(1)
}

impl Frame {
    /// Decodes a raw Ethernet frame (`NewFrame`).
    pub fn new(attribute: NfAttribute) -> Result<Self, PacketError> {
        let data = &attribute.payload;
        let ethernet = EthernetHeader::parse(data)?;

        let (ipv4, ipv6, tcp_offset, is_ipv6, src_ip, dst_ip) = match ethernet.ethertype {
            ETHERTYPE_IPV4 => {
                let ipv4 = Ipv4Header::parse(&data[EthernetHeader::LEN..])?;
                if ipv4.protocol != wire::PROTO_TCP {
                    return Err(PacketError::Wire(WireError::UnsupportedProtocol(
                        ipv4.protocol,
                    )));
                }
                let tcp_offset = EthernetHeader::LEN + ipv4.header_len();
                (
                    Some(ipv4.clone()),
                    None,
                    tcp_offset,
                    false,
                    IpAddr::V4(ipv4.src),
                    IpAddr::V4(ipv4.dst),
                )
            }
            ETHERTYPE_IPV6 => {
                let ipv6 = Ipv6Header::parse(&data[EthernetHeader::LEN..])?;
                if ipv6.next_header != wire::PROTO_TCP {
                    return Err(PacketError::Wire(WireError::UnsupportedProtocol(
                        ipv6.next_header,
                    )));
                }
                (
                    None,
                    Some(ipv6.clone()),
                    EthernetHeader::LEN + Ipv6Header::LEN,
                    true,
                    IpAddr::V6(ipv6.src),
                    IpAddr::V6(ipv6.dst),
                )
            }
            other => return Err(PacketError::Wire(WireError::UnsupportedEtherType(other))),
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
            ethernet,
            ipv4,
            ipv6,
            tcp,
            src_addr,
            dst_addr,
            is_ipv6,
            payload,
        })
    }

    /// Serializes the frame (`Serialize`).
    pub fn serialize(&self) -> Result<Vec<u8>, WireError> {
        self.serialize_with(self.tcp.seq, &self.payload)
    }

    fn serialize_with(&self, seq: u32, payload: &[u8]) -> Result<Vec<u8>, WireError> {
        let mut tcp = self.tcp.clone();
        tcp.seq = seq;
        let mut out = self.ethernet.to_bytes();
        out.extend_from_slice(&wire::encode_ip_tcp(
            self.ipv4.as_ref(),
            self.ipv6.as_ref(),
            &tcp,
            payload,
        )?);
        Ok(out)
    }

    /// Serializes with the default fragmentation settings (`SerializeWithFragment`).
    pub fn serialize_with_fragment(&self) -> Result<Vec<u8>, WireError> {
        let frames = self.serialize_fragments(&FragmentConfig {
            enable: true,
            out_of_order: false,
            min_fragments: 3,
            first_fragment_size: 10,
            fragment_size: 256,
        })?;

        log::info!(
            "Serialized with fragmentation original_payload_size={} fragments={} src={} dst={}",
            self.payload.len(),
            frames.len(),
            self.src_addr,
            self.dst_addr
        );

        let mut combined = Vec::new();
        for frame in frames {
            combined.extend_from_slice(&frame);
        }
        Ok(combined)
    }

    /// Splits the TCP payload into fragments (`SerializeFragments`).
    pub fn serialize_fragments(
        &self,
        cfg: &FragmentConfig,
    ) -> Result<Vec<Vec<u8>>, WireError> {
        if !cfg.enable {
            return Ok(vec![self.serialize()?]);
        }

        if self.payload.is_empty() || self.tcp.flags & TcpHeader::FIN != 0 {
            return Ok(vec![self.serialize()?]);
        }

        let payload_len = self.payload.len();
        let mut fragment_size = cfg.fragment_size;
        let mut num_fragments: i32;

        if fragment_size <= 0 {
            if cfg.min_fragments > 0 {
                num_fragments = cfg.min_fragments;
                fragment_size = (payload_len as i32 + num_fragments - 1) / num_fragments;
            } else {
                num_fragments = 2;
                fragment_size = (payload_len as i32 + 1) / 2;
            }
        } else {
            num_fragments = (payload_len as i32 + fragment_size - 1) / fragment_size;
            if cfg.min_fragments > 0 && num_fragments < cfg.min_fragments {
                num_fragments = cfg.min_fragments;
                fragment_size = (payload_len as i32 + num_fragments - 1) / num_fragments;
            }
        }

        if num_fragments < 2 && payload_len >= 2 {
            num_fragments = 2;
            fragment_size = (payload_len as i32 + 1) / 2;
        }

        struct Fragment {
            offset: usize,
            length: usize,
            seq: u32,
        }

        let mut fragments = Vec::with_capacity(num_fragments.max(1) as usize);
        let base_seq = self.tcp.seq;

        let mut first_size = cfg.first_fragment_size;
        if first_size <= 0 {
            first_size = random_below(5) as i32 + 1;
        }
        if first_size as usize > payload_len {
            first_size = payload_len as i32;
        }

        fragments.push(Fragment {
            offset: 0,
            length: first_size as usize,
            seq: base_seq,
        });
        let mut offset = first_size as usize;
        let fragment_size = fragment_size.max(1) as usize;

        while offset < payload_len {
            let mut length = fragment_size;
            if offset + length > payload_len {
                length = payload_len - offset;
            }
            fragments.push(Fragment {
                offset,
                length,
                seq: base_seq.wrapping_add(offset as u32),
            });
            offset += length;
        }

        // Fisher-Yates shuffle.
        if cfg.out_of_order && fragments.len() > 1 {
            for index in (1..fragments.len()).rev() {
                let swap_with = random_below((index + 1) as u32) as usize;
                fragments.swap(index, swap_with);
            }
        }

        let mut packets = Vec::with_capacity(fragments.len());
        for (index, fragment) in fragments.iter().enumerate() {
            let data = self.serialize_with(
                fragment.seq,
                &self.payload[fragment.offset..fragment.offset + fragment.length],
            )?;
            log::info!(
                "Serialized fragment index={} size={} src={} dst={}",
                index,
                fragment.length,
                self.src_addr,
                self.dst_addr
            );
            packets.push(data);
        }
        Ok(packets)
    }
}
