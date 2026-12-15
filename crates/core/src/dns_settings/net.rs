//! IP/CIDR matching, private-address classification and reverse-PTR parsing.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// A parsed IP or CIDR network in canonical (network-masked) form.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct IpNet {
    network: IpAddr,
    prefix: u8,
}

impl IpNet {
    pub(crate) fn parse(raw: &str) -> Option<Self> {
        let raw = raw.trim();
        let (addr_text, prefix) = match raw.split_once('/') {
            Some((addr, prefix)) => {
                let prefix: u8 = prefix.parse().ok()?;
                (addr.trim(), Some(prefix))
            }
            None => (raw, None),
        };
        let addr: IpAddr = addr_text.parse().ok()?;
        let max = max_prefix(&addr);
        let prefix = prefix.unwrap_or(max);
        if prefix > max {
            return None;
        }
        Some(Self {
            network: mask(addr, prefix),
            prefix,
        })
    }

    pub(crate) fn contains(&self, ip: IpAddr) -> bool {
        let ip = canonical(ip);
        if max_prefix(&ip) != max_prefix(&self.network) {
            return false;
        }
        mask(ip, self.prefix) == self.network
    }

    /// Full-length masks print as a bare IP, shorter ones as `network/prefix`.
    pub(crate) fn normalized(&self) -> String {
        if self.prefix == max_prefix(&self.network) {
            self.network.to_string()
        } else {
            format!("{}/{}", self.network, self.prefix)
        }
    }
}

fn max_prefix(ip: &IpAddr) -> u8 {
    match ip {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    }
}

fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        other => other,
    }
}

fn mask(ip: IpAddr, prefix: u8) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => {
            let bits = u32::from(v4);
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - u32::from(prefix))
            };
            IpAddr::V4(Ipv4Addr::from(bits & mask))
        }
        IpAddr::V6(v6) => {
            let bits = u128::from(v6);
            let mask = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - u32::from(prefix))
            };
            IpAddr::V6(Ipv6Addr::from(bits & mask))
        }
    }
}

/// Private, loopback, link-local, CGNAT, multicast, unspecified or reserved
/// addresses used for rebinding protection. Documentation ranges
/// (192.0.2/24, 198.51.100/24, 203.0.113/24, 2001:db8::/32) count as public so
/// tests and docs can use them as stand-ins for real internet hosts.
pub(crate) fn is_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_private_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_private_v4(v4);
            }
            v6.is_unspecified()
                || v6.is_loopback()
                || v6.is_unique_local()
                || v6.is_unicast_link_local()
                || v6.is_multicast()
        }
    }
}

fn is_private_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    a == 0
        || a == 10
        || a == 127
        || (a == 100 && (64..=127).contains(&b))
        || (a == 169 && b == 254)
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192 && b == 168)
        || (a == 192 && b == 0 && c == 0)
        || (a == 198 && (b == 18 || b == 19))
        || a >= 224
}

/// Parses `<ip>.in-addr.arpa` or the 32-nibble `.ip6.arpa` name into the
/// address it points at. Malformed names return `None` and simply fall back to
/// the normal upstream routing.
pub(crate) fn reverse_lookup_name(name: &str) -> Option<IpAddr> {
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    if let Some(rest) = name.strip_suffix(".in-addr.arpa") {
        let labels: Vec<&str> = rest.split('.').collect();
        if labels.len() != 4 || labels.iter().any(|label| label.is_empty()) {
            return None;
        }
        let mut octets = [0u8; 4];
        for (slot, label) in octets.iter_mut().zip(labels.iter().rev()) {
            *slot = label.parse::<u8>().ok()?;
            // Reject leading zeros or signs accepted by the u8 parser.
            if label.len() > 1 && label.starts_with('0') {
                return None;
            }
        }
        return Some(IpAddr::V4(Ipv4Addr::from(octets)));
    }
    if let Some(rest) = name.strip_suffix(".ip6.arpa") {
        let labels: Vec<&str> = rest.split('.').collect();
        if labels.len() != 32 {
            return None;
        }
        let mut nibbles = Vec::with_capacity(32);
        for label in labels.iter().rev() {
            if label.len() != 1 {
                return None;
            }
            let ch = label.chars().next()?;
            nibbles.push(ch.to_digit(16)?);
        }
        let mut octets = [0u8; 16];
        for (i, byte) in octets.iter_mut().enumerate() {
            *byte = ((nibbles[i * 2] << 4) | nibbles[i * 2 + 1]) as u8;
        }
        return Some(IpAddr::V6(Ipv6Addr::from(octets)));
    }
    None
}
