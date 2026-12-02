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
