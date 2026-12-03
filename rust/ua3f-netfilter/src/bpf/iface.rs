//! Interface discovery for the tc eBPF offload.
//!
//! The Go implementation asks netlink for every interface, its encapsulation
//! type and its IPv4 routes. This port uses `getifaddrs(3)` for the interface
//! list/flags/addresses, `/sys/class/net/<name>/type` for the ARPHRD
//! encapsulation and `/proc/net/route` plus an `ip -4 route show table all`
//! fallback for the IPv4 default routes. No extra netlink crate is needed and
//! the observable selection rules match `internal/bpf/tc/tc.go`:
//!
//! * loopback interfaces and `lo`/`br-lan` are skipped silently;
//! * the interface must be ARPHRD_ETHER or ARPHRD_PPP ("ether"/"ppp");
//! * the interface must have an IPv4 address;
//! * the interface must carry an IPv4 default route (0.0.0.0/0).
//!
//! Go's `netlink.RouteList(nil, AF_INET)` dumps every IPv4 routing table.
//! `/proc/net/route` only exposes the main table, so the `ip` fallback is
//! needed on policy-routed/multi-WAN hosts where the default route lives in a
//! policy table (for example mwan3's table 100). The fallback is best-effort:
//! if `ip` is missing or fails, the main-table result is preserved.

use std::collections::{BTreeMap, HashSet};
use std::ffi::CStr;
use std::io;

/// Interfaces the Go code never attaches to (`skipInterfaces`).
const SKIP_INTERFACES: &[&str] = &["lo", "br-lan"];

const ARPHRD_ETHER: u32 = 1;
const ARPHRD_PPP: u32 = 512;

/// One interface as reported by the kernel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Interface {
    pub name: String,
    pub index: u32,
    pub flags: u32,
    /// `IFLA_*`/ARPHRD type from `/sys/class/net/<name>/type`.
    pub arp_type: Option<u32>,
    pub has_ipv4: bool,
}

/// An interface selected for tc attachment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcInterface {
    pub name: String,
    pub index: u32,
}

/// Why [`eligible_interfaces`] skipped an interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InterfaceSkip {
    NotEthernetOrPppoe,
    NoIpv4Address,
    NotDefaultRoute,
}

impl InterfaceSkip {
    pub fn reason(self) -> &'static str {
        match self {
            Self::NotEthernetOrPppoe => "not ethernet or pppoe",
            Self::NoIpv4Address => "no ipv4 address",
            Self::NotDefaultRoute => "not on ipv4 default route",
        }
    }
}

/// Whether `iface` passes the Go selection checks.
pub fn classify(
    iface: &Interface,
    default_route_interfaces: &HashSet<String>,
) -> Result<(), InterfaceSkip> {
    if !is_ethernet_or_ppp(iface.arp_type) {
        return Err(InterfaceSkip::NotEthernetOrPppoe);
    }
    if !iface.has_ipv4 {
        return Err(InterfaceSkip::NoIpv4Address);
    }
    if !default_route_interfaces.contains(&iface.name) {
        return Err(InterfaceSkip::NotDefaultRoute);
    }
    Ok(())
}

/// `isEthernetOrPPPInterface`: netlink exposes ARPHRD_ETHER as "ether" and
/// ARPHRD_PPP as "ppp"; anything else (wireguard, tun, ...) is not eligible.
pub fn is_ethernet_or_ppp(arp_type: Option<u32>) -> bool {
    matches!(arp_type, Some(ARPHRD_ETHER | ARPHRD_PPP))
}

fn is_skipped(iface: &Interface) -> bool {
    if iface.flags & libc::IFF_LOOPBACK as u32 != 0 {
        return true;
    }
    SKIP_INTERFACES.contains(&iface.name.as_str())
}

/// Enumerates every interface together with the data the selection needs.
pub fn list_interfaces() -> io::Result<Vec<Interface>> {
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs writes a valid, freeifaddrs-owned list into `head`.
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: head is either null (handled above) or owned by the guard.
    let _guard = IfAddrsGuard(head);

    let mut by_name: BTreeMap<String, (u32, bool)> = BTreeMap::new();
    let mut cursor = head;
    while !cursor.is_null() {
        // SAFETY: cursor walks the list returned by getifaddrs.
        let entry = unsafe { &*cursor };
        cursor = entry.ifa_next;

        if entry.ifa_name.is_null() {
            continue;
        }
        // SAFETY: ifa_name is a NUL-terminated string owned by the list.
        let name = unsafe { CStr::from_ptr(entry.ifa_name) }
            .to_string_lossy()
            .into_owned();
        let slot = by_name.entry(name).or_insert((0, false));
        slot.0 |= entry.ifa_flags;
        if !entry.ifa_addr.is_null() {
            // SAFETY: ifa_addr points to a sockaddr whose sa_family is valid.
            let family = unsafe { (*entry.ifa_addr).sa_family as i32 };
            if family == libc::AF_INET {
                slot.1 = true;
            }
        }
    }

    let mut interfaces: Vec<Interface> = by_name
        .into_iter()
        .filter_map(|(name, (flags, has_ipv4))| {
            let index = interface_index(&name);
            if index == 0 {
                return None;
            }
            Some(Interface {
                arp_type: interface_arp_type(&name),
                name,
                index,
                flags,
                has_ipv4,
            })
        })
        .collect();
    interfaces.sort_by_key(|iface| iface.index);
    Ok(interfaces)
}

struct IfAddrsGuard(*mut libc::ifaddrs);

impl Drop for IfAddrsGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: the pointer came from getifaddrs and is only freed once.
            unsafe { libc::freeifaddrs(self.0) };
        }
    }
}

fn interface_index(name: &str) -> u32 {
    let Ok(cname) = std::ffi::CString::new(name) else {
        return 0;
    };
    // SAFETY: cname is a valid NUL-terminated interface name.
    let index = unsafe { libc::if_nametoindex(cname.as_ptr()) };
    if index != 0 {
        return index;
    }
    read_sysfs_u32(name, "ifindex").unwrap_or(0)
}

fn interface_arp_type(name: &str) -> Option<u32> {
    read_sysfs_u32(name, "type")
}

fn read_sysfs_u32(name: &str, attribute: &str) -> Option<u32> {
    // Interface names cannot contain '/', so the path stays inside
    // /sys/class/net. Reject other separators defensively.
    if name.is_empty() || name.contains('/') || name.contains('\0') {
        return None;
    }
    let path = format!("/sys/class/net/{name}/{attribute}");
    std::fs::read_to_string(path).ok()?.trim().parse().ok()
}

/// Returns `true` when both the destination and the mask are 0.0.0.0/0.
pub fn is_ipv4_default_route(destination: u32, mask: u32) -> bool {
    destination == 0 && mask == 0
}

/// Parses `/proc/net/route` and returns the names of interfaces that carry an
/// IPv4 default route.
///
/// The file has one route per line with the interface name in column 0, the
/// destination in column 1 and the mask in column 7, both in little-endian
/// hexadecimal (`/proc/net/route` uses the kernel's host byte order).
pub fn parse_default_route_interfaces(contents: &str) -> HashSet<String> {
    let mut interfaces = HashSet::new();
    for line in contents.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 8 {
            continue;
        }
        let (Ok(destination), Ok(mask)) = (
            u32::from_str_radix(fields[1], 16),
            u32::from_str_radix(fields[7], 16),
        ) else {
            continue;
        };
        if is_ipv4_default_route(destination, mask) {
            interfaces.insert(fields[0].to_string());
        }
    }
    interfaces
}

/// Parses `ip -4 route show table all` output, collecting interface names
/// from every default route, including multipath `nexthop` continuation
/// lines.
///
/// Examples:
///
/// ```text
/// default via 192.0.2.1 dev eth0 proto dhcp metric 100
/// default via 198.51.100.1 dev ppp0 table 100
/// default proto static metric 10
///         nexthop via 203.0.113.1 dev wan0 weight 1
///         nexthop via 203.0.113.2 dev wan1 weight 1
/// ```
pub fn parse_ip_route_default_interfaces(contents: &str) -> HashSet<String> {
    let mut interfaces = HashSet::new();
    let mut in_default = false;
    for line in contents.lines() {
        let trimmed = line.trim_start();
        if trimmed.is_empty() {
            in_default = false;
            continue;
        }
        // Multipath route members are indented; keep collecting their `dev`
        // tokens until the next top-level route starts.
        let continuation = line.starts_with(' ') || line.starts_with('\t');
        if !continuation {
            in_default = trimmed == "default"
                || trimmed.starts_with("default ")
                || trimmed.starts_with("default\t");
        }
        if !in_default {
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        for (index, field) in fields.iter().enumerate() {
            if *field == "dev" {
                if let Some(name) = fields.get(index + 1) {
                    interfaces.insert((*name).to_string());
                }
            }
        }
    }
    interfaces
}

/// Best-effort all-table IPv4 default route dump (Go uses
/// `netlink.RouteList(nil, AF_INET)`). `/proc/net/route` is main-table only,
/// so this fallback covers policy-routed/multi-WAN hosts when the `ip`
/// command is available. Failure is non-fatal.
fn ip_default_route_interfaces() -> Option<HashSet<String>> {
    let output = std::process::Command::new("ip")
        .args(["-4", "route", "show", "table", "all"])
        .output()
        .ok()?;
    if !output.status.success() {
        log::debug!(
            "ip route all-table fallback failed status={:?} stderr={}",
            output.status.code(),
            String::from_utf8_lossy(&output.stderr).trim()
        );
        return None;
    }
    let contents = String::from_utf8_lossy(&output.stdout);
    Some(parse_ip_route_default_interfaces(&contents))
}

/// Reads `/proc/net/route` (`RouteList(nil, AF_INET)` in Go) and merges the
/// all-table `ip` fallback.
pub fn default_route_interfaces() -> io::Result<HashSet<String>> {
    let mut interfaces = match std::fs::read_to_string("/proc/net/route") {
        Ok(contents) => parse_default_route_interfaces(&contents),
        Err(error) => {
            // Preserve the old error unless the fallback can supply a usable
            // result on hosts without /proc/net/route.
            match ip_default_route_interfaces() {
                Some(interfaces) if !interfaces.is_empty() => return Ok(interfaces),
                _ => return Err(error),
            }
        }
    };
    if let Some(extra) = ip_default_route_interfaces() {
        interfaces.extend(extra);
    }
    Ok(interfaces)
}

/// `NewTC` interface selection: applies the skip rules, logs every rejected
/// and accepted interface, and returns the attach targets.
pub fn eligible_interfaces() -> io::Result<Vec<TcInterface>> {
    let interfaces = list_interfaces()?;
    let default_routes = default_route_interfaces()?;

    let mut eligible = Vec::new();
    for iface in interfaces {
        if is_skipped(&iface) {
            continue;
        }
        match classify(&iface, &default_routes) {
            Ok(()) => {
                log::info!(
                    "Eligible interface for TC name={} index={}",
                    iface.name,
                    iface.index
                );
                eligible.push(TcInterface {
                    name: iface.name,
                    index: iface.index,
                });
            }
            Err(reason) => {
                log::info!(
                    "Skip interface for TC name={} index={} reason={}",
                    iface.name,
                    iface.index,
                    reason.reason()
                );
            }
        }
    }
    Ok(eligible)
}

/// Fallback for callers that only have a name (used by the integration test).
pub fn interface_index_from_name(name: &str) -> Option<u32> {
    let index = interface_index(name);
    (index != 0).then_some(index)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn iface(name: &str, arp_type: u32, has_ipv4: bool) -> Interface {
        Interface {
            name: name.to_string(),
            index: 1,
            flags: 0,
            arp_type: Some(arp_type),
            has_ipv4,
        }
    }

    #[test]
    fn ethernet_and_ppp_are_eligible_encapsulations() {
        assert!(is_ethernet_or_ppp(Some(ARPHRD_ETHER)));
        assert!(is_ethernet_or_ppp(Some(ARPHRD_PPP)));
        assert!(!is_ethernet_or_ppp(Some(65534)));
        assert!(!is_ethernet_or_ppp(None));
    }

    #[test]
    fn classify_matches_go_selection_order() {
        let defaults: HashSet<String> = ["eth0".to_string()].into_iter().collect();
        assert_eq!(
            classify(&iface("wg0", 65534, true), &defaults),
            Err(InterfaceSkip::NotEthernetOrPppoe)
        );
        assert_eq!(
            classify(&iface("eth0", ARPHRD_ETHER, false), &defaults),
            Err(InterfaceSkip::NoIpv4Address)
        );
        assert_eq!(
            classify(&iface("eth1", ARPHRD_ETHER, true), &defaults),
            Err(InterfaceSkip::NotDefaultRoute)
        );
        assert_eq!(
            classify(&iface("eth0", ARPHRD_ETHER, true), &defaults),
            Ok(())
        );
        assert_eq!(
            classify(&iface("ppp0", ARPHRD_PPP, true), &defaults),
            Err(InterfaceSkip::NotDefaultRoute)
        );
    }

    #[test]
    fn parses_default_routes_from_proc_net_route() {
        let contents = "\
Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT
eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0
eth1\t0001A8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0
ppp0\t00000000\t00000000\t0001\t0\t0\t0\t00000000\t0\t0\t0
lo\t00000000\t00000000\t0001\t0\t0\t0\t00000000\t0\t0\t0
";
        let routes = parse_default_route_interfaces(contents);
        assert!(routes.contains("eth0"));
        assert!(routes.contains("ppp0"));
        assert!(routes.contains("lo"));
        assert!(!routes.contains("eth1"));
    }

    #[test]
    fn parses_all_table_default_routes_from_ip_output() {
        let contents = "\
default via 192.0.2.1 dev eth0 proto dhcp metric 100
default via 198.51.100.1 dev ppp0 table 100
default proto static metric 10
\tnexthop via 203.0.113.1 dev wan0 weight 1
\tnexthop via 203.0.113.2 dev wan1 weight 1
10.0.0.0/8 dev eth1 scope link table 200
default dev wlan0 scope link metric 20
";
        let routes = parse_ip_route_default_interfaces(contents);
        assert!(routes.contains("eth0"));
        assert!(routes.contains("ppp0"), "policy-table default route");
        assert!(routes.contains("wan0"), "multipath nexthop");
        assert!(routes.contains("wan1"), "multipath nexthop");
        assert!(routes.contains("wlan0"));
        assert!(!routes.contains("eth1"), "non-default route ignored");
    }

    #[test]
    fn ip_parser_handles_unreachable_and_non_default_lines() {
        let contents = "\
unreachable default metric 4278198272
blackhole 198.51.100.0/24
default via 192.0.2.1 dev eth0
";
        let routes = parse_ip_route_default_interfaces(contents);
        let expected: HashSet<String> = ["eth0".to_string()].into_iter().collect();
        assert_eq!(routes, expected);
    }

    #[test]
    fn ignores_malformed_route_lines() {
        let contents = "header\nshort line\neth0 zzzz 0 0 0 0 0 zzzz 0 0 0\n";
        assert!(parse_default_route_interfaces(contents).is_empty());
    }

    #[test]
    fn loopback_and_br_lan_are_skipped() {
        let mut loopback = iface("lo", ARPHRD_ETHER, true);
        loopback.flags = libc::IFF_LOOPBACK as u32;
        assert!(is_skipped(&loopback));
        assert!(is_skipped(&iface("br-lan", ARPHRD_ETHER, true)));
        assert!(is_skipped(&iface("lo", ARPHRD_ETHER, true)));
        assert!(!is_skipped(&iface("eth0", ARPHRD_ETHER, true)));
    }

    #[test]
    fn default_route_predicate_requires_zero_destination_and_mask() {
        assert!(is_ipv4_default_route(0, 0));
        assert!(!is_ipv4_default_route(0, 0x00ff_ffff));
        assert!(!is_ipv4_default_route(0x0000_0001, 0));
    }
}
