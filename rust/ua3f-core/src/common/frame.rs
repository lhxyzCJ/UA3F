//! Port of `internal/common/frame.go`: a decoded NFQUEUE layer-2 Ethernet
//! frame (Ethernet + IPv4/IPv6 + TCP) with optional fragmentation.

use super::packet::{decode_ip_layer, zero_tcp_header, NfAttribute, PacketError};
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
    /// Raw IPv6 Hop-by-Hop header bytes retained from decoding. gopacket's
    /// `IPv6` layer keeps this header and serializes it again.
    pub hop_by_hop: Option<Vec<u8>>,
    /// TCP payload.
    pub payload: Vec<u8>,
}

/// Returns `crypto/rand`-quality OS randomness, matching Go's `crypto/rand`
/// use for fragmentation choices.
fn os_random_u32() -> u32 {
    let mut bytes = [0u8; 4];
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        // SAFETY: `bytes` is a valid writable buffer of the given length.
        let result =
            unsafe { libc::getrandom(bytes.as_mut_ptr().cast::<libc::c_void>(), bytes.len(), 0) };
        if result == bytes.len() as isize {
            return u32::from_ne_bytes(bytes);
        }
    }
    if let Ok(mut file) = std::fs::File::open("/dev/urandom") {
        use std::io::Read;
        if file.read_exact(&mut bytes).is_ok() {
            return u32::from_ne_bytes(bytes);
        }
    }
    0
}

fn random_below(bound: u32) -> u32 {
    let bound = bound.max(1);
    if bound == 1 {
        return 0;
    }
    let range = u64::from(u32::MAX) + 1;
    let limit = range - (range % u64::from(bound));
    loop {
        let value = u64::from(os_random_u32());
        if value < limit {
            return (value % u64::from(bound)) as u32;
        }
    }
}

impl Frame {
    /// Decodes a raw Ethernet frame (`NewFrame`).
    pub fn new(attribute: NfAttribute) -> Result<Self, PacketError> {
        let data = &attribute.payload;
        let ethernet = EthernetHeader::parse(data)?;

        let ip_data = &data[EthernetHeader::LEN..];
        let version = ip_data.first().map(|byte| byte >> 4).unwrap_or(0);
        match ethernet.ethertype {
            ETHERTYPE_IPV4 if version == 4 => {}
            ETHERTYPE_IPV6 if version == 6 => {}
            ETHERTYPE_IPV4 | ETHERTYPE_IPV6 => {
                return Err(PacketError::Wire(WireError::UnsupportedVersion(version)));
            }
            other => return Err(PacketError::Wire(WireError::UnsupportedEtherType(other))),
        }

        let ip = decode_ip_layer(ip_data)?;
        let transport_offset = EthernetHeader::LEN + ip.transport_offset;
        let payload_end = EthernetHeader::LEN + ip.payload_end;
        let empty_transport = ip.transport_offset >= ip.payload_end;

        // `NewFrame` uses a parser without `IgnoreUnsupported`: an unsupported
        // transport/extension is an error, but an empty IP payload still stops
        // the parser successfully with a zero TCP layer.
        if !empty_transport && (ip.fragmented || ip.next_header != wire::PROTO_TCP) {
            return Err(PacketError::Wire(WireError::UnsupportedProtocol(
                ip.next_header,
            )));
        }
        let tcp = if empty_transport {
            zero_tcp_header()
        } else {
            TcpHeader::parse(&data[transport_offset..payload_end])?
        };
        let payload_offset = transport_offset + tcp.header_len();
        let payload = if payload_offset <= payload_end {
            data[payload_offset..payload_end].to_vec()
        } else {
            Vec::new()
        };

        let src_addr = format!("{}:{}", ip.src_ip, tcp.src_port);
        let dst_addr = format!("{}:{}", ip.dst_ip, tcp.dst_port);

        Ok(Self {
            attribute,
            ethernet,
            ipv4: ip.ipv4,
            ipv6: ip.ipv6,
            tcp,
            src_addr,
            dst_addr,
            is_ipv6: ip.is_ipv6,
            hop_by_hop: ip.hop_by_hop,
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
        out.extend_from_slice(&wire::encode_ip_tcp_with_hop_by_hop(
            self.ipv4.as_ref(),
            self.ipv6.as_ref(),
            &tcp,
            payload,
            self.hop_by_hop.as_deref(),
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
    pub fn serialize_fragments(&self, cfg: &FragmentConfig) -> Result<Vec<Vec<u8>>, WireError> {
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
