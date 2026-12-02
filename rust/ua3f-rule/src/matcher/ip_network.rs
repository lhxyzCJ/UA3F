//! A minimal CIDR network (replacement for Go's `net.IPNet`).

use std::net::IpAddr;

/// An IP network parsed from `address/prefix` (`net.ParseCIDR`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpNetwork {
    addr: IpAddr,
    prefix: u8,
}

impl IpNetwork {
    /// The canonical CIDR string (`ipNet.String()` in Go).
    pub fn to_cidr_string(&self) -> String {
        // Go `net.IPNet.String()` prints the masked network address.
        let masked = match self.addr {
            IpAddr::V4(address) => {
                let mask = if self.prefix == 0 {
                    0
                } else {
                    u32::MAX << (32 - self.prefix)
                };
                IpAddr::V4(std::net::Ipv4Addr::from(u32::from(address) & mask))
            }
            IpAddr::V6(address) => {
                let mask = if self.prefix == 0 {
                    0
                } else {
                    u128::MAX << (128 - self.prefix)
                };
                IpAddr::V6(std::net::Ipv6Addr::from(u128::from(address) & mask))
            }
        };
        format!("{}/{}", masked, self.prefix)
    }

    /// Parses a CIDR string; a bare address gets `/32` before parsing, exactly
    /// like `match.NewIPCIDR` / `NewSrcIP`.
    pub fn parse_with_default_prefix(value: &str) -> Option<Self> {
        let value = if value.contains('/') {
            value.to_string()
        } else {
            format!("{value}/32")
        };
        let (address, prefix) = value.split_once('/')?;
        let addr: IpAddr = address.parse().ok()?;
        let prefix: u8 = prefix.parse().ok()?;
        let max_prefix = match addr {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if prefix > max_prefix {
            return None;
        }

        // Go `net.ParseCIDR` stores the address in 16-byte form and
        // `IPNet.String`/`Contains` normalize an IPv4-mapped network (and a
        // /96-or-longer prefix) to 4-byte IPv4 form. Match that: a mapped
        // `::ffff:192.0.2.0/120` is the IPv4 network `192.0.2.0/24`.
        if let IpAddr::V6(address) = addr {
            if prefix >= 96 {
                if let Some(mapped) = address.to_ipv4_mapped() {
                    return Some(Self {
                        addr: IpAddr::V4(mapped),
                        prefix: prefix - 96,
                    });
                }
            }
        }

        Some(Self { addr, prefix })
    }

    /// `net.IPNet.Contains`.
    pub fn contains(&self, ip: IpAddr) -> bool {
        // Go `net.IPNet.Contains` treats IPv4-mapped IPv6 addresses as IPv4.
        let ip = match ip {
            IpAddr::V6(address) => match address.to_ipv4_mapped() {
                Some(mapped) => IpAddr::V4(mapped),
                None => ip,
            },
            other => other,
        };
        match (self.addr, ip) {
            (IpAddr::V4(network), IpAddr::V4(address)) => {
                let mask = if self.prefix == 0 {
                    0
                } else {
                    u32::MAX << (32 - self.prefix)
                };
                (u32::from(network) & mask) == (u32::from(address) & mask)
            }
            (IpAddr::V6(network), IpAddr::V6(address)) => {
                let mask = if self.prefix == 0 {
                    0
                } else {
                    u128::MAX << (128 - self.prefix)
                };
                (u128::from(network) & mask) == (u128::from(address) & mask)
            }
            _ => false,
        }
    }
}
