//! Kernel neighbor table (IPv4 ARP + IPv6 NDP) via `NETLINK_ROUTE`.
//!
//! Passive: dumps `RTM_GETNEIGH` from the kernel, no active probing. Online rule
//! documented in `is_online`: reachable, stale, delay and probe count as online;
//! incomplete, failed, noarp, permanent and none do not. Non-Linux builds return
//! no neighbors.

use super::types::Neighbor;

#[cfg(any(target_os = "linux", test))]
use crate::devices::types::normalize_mac;

/// Parses `/proc/net/arp` for the fallback path (IPv4 only). Used when the
/// netlink socket is unavailable, e.g. a service sandbox without AF_NETLINK.
#[cfg(any(target_os = "linux", test))]
pub(super) fn parse_arp_table(text: &str) -> Vec<Neighbor> {
    let mut neighbors = Vec::new();
    for line in text.lines() {
        let mut fields = line.split_whitespace();
        let (Some(ip), Some(_hw_type), Some(flags), Some(hw_address), Some(_mask), Some(device)) = (
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
        ) else {
            continue;
        };
        let Ok(ip) = ip.parse::<std::net::IpAddr>() else {
            continue;
        };
        let digits = flags
            .strip_prefix("0x")
            .or_else(|| flags.strip_prefix("0X"))
            .unwrap_or(flags);
        let Ok(flags) = u32::from_str_radix(digits, 16) else {
            continue;
        };
        let mac = normalize_mac(hw_address).filter(|mac| mac != "00:00:00:00:00:00");
        neighbors.push(Neighbor {
            ip,
            mac,
            interface: Some(device.to_string()),
            online: flags & 0x2 != 0,
        });
    }
    neighbors
}

#[cfg(target_os = "linux")]
mod linux {
    use std::collections::HashMap;
    use std::io::ErrorKind;
    use std::net::IpAddr;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    use netlink_packet_core::{NLM_F_DUMP, NLM_F_REQUEST, NetlinkMessage, NetlinkPayload};
    use netlink_packet_route::RouteNetlinkMessage;
    use netlink_packet_route::neighbour::{
        NeighbourAddress, NeighbourAttribute, NeighbourMessage, NeighbourState,
    };
    use netlink_sys::{Socket, SocketAddr, protocols::NETLINK_ROUTE};

    use super::Neighbor;
    use crate::devices::types::normalize_mac;

    const RECV_TIMEOUT: Duration = Duration::from_secs(1);
    const RECV_BUFFER: usize = 32 * 1024;
    static FALLBACK_WARNED: AtomicBool = AtomicBool::new(false);

    pub(super) fn neighbors() -> Vec<Neighbor> {
        match dump() {
            Ok(neighbors) => neighbors,
            Err(err) => {
                let first = !FALLBACK_WARNED.swap(true, Ordering::Relaxed);
                let fallback = std::fs::read_to_string("/proc/net/arp")
                    .map(|text| super::parse_arp_table(&text))
                    .unwrap_or_default();
                if first {
                    tracing::warn!(
                        error = %err,
                        fallback_entries = fallback.len(),
                        "neighbor table dump failed; using /proc/net/arp IPv4 fallback"
                    );
                }
                fallback
            }
        }
    }

    fn dump() -> std::io::Result<Vec<Neighbor>> {
        let mut socket = Socket::new(NETLINK_ROUTE)?;
        socket.bind_auto()?;
        socket.set_non_blocking(true)?;

        let mut packet = NetlinkMessage::from(RouteNetlinkMessage::GetNeighbour(
            NeighbourMessage::default(),
        ));
        packet.header.flags = NLM_F_REQUEST | NLM_F_DUMP;
        packet.header.sequence_number = 1;
        packet.finalize();
        let mut request = vec![0u8; packet.buffer_len()];
        packet.serialize(&mut request);
        socket.send_to(&request, &SocketAddr::new(0, 0), 0)?;

        let interfaces = interface_names();
        let deadline = Instant::now() + RECV_TIMEOUT;
        let mut buf = vec![0u8; RECV_BUFFER];
        let mut found = Vec::new();
        loop {
            let received = match socket.recv_from(&mut &mut buf[..], 0) {
                Ok((len, _)) => len,
                Err(err) if err.kind() == ErrorKind::WouldBlock => {
                    if Instant::now() >= deadline {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(2));
                    continue;
                }
                Err(err) => return Err(err),
            };
            let message = NetlinkMessage::<RouteNetlinkMessage>::deserialize(&buf[..received])
                .map_err(|err| std::io::Error::new(ErrorKind::InvalidData, err.to_string()))?;
            match message.payload {
                NetlinkPayload::Done(_) | NetlinkPayload::Error(_) => break,
                NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewNeighbour(msg)) => {
                    if let Some(neighbor) = parse_neighbor(msg, &interfaces) {
                        found.push(neighbor);
                    }
                }
                _ => {}
            }
            if Instant::now() >= deadline {
                break;
            }
        }
        Ok(found)
    }

    fn parse_neighbor(
        message: NeighbourMessage,
        interfaces: &HashMap<u32, String>,
    ) -> Option<Neighbor> {
        let mut ip = None;
        let mut mac = None;
        for attribute in message.attributes {
            match attribute {
                NeighbourAttribute::Destination(NeighbourAddress::Inet(v4)) => {
                    ip = Some(IpAddr::V4(v4));
                }
                NeighbourAttribute::Destination(NeighbourAddress::Inet6(v6)) => {
                    ip = Some(IpAddr::V6(v6));
                }
                NeighbourAttribute::LinkLayerAddress(bytes) => mac = format_mac(&bytes),
                _ => {}
            }
        }
        let ip = ip?;
        Some(Neighbor {
            ip,
            mac,
            interface: interfaces.get(&message.header.ifindex).cloned(),
            online: is_online(message.header.state),
        })
    }

    /// Reachable/stale/delay/probe count as online; other states do not.
    fn is_online(state: NeighbourState) -> bool {
        matches!(
            state,
            NeighbourState::Reachable
                | NeighbourState::Stale
                | NeighbourState::Delay
                | NeighbourState::Probe
        )
    }

    fn format_mac(bytes: &[u8]) -> Option<String> {
        // Incomplete/failed neighbor entries carry an all-zero link-layer
        // address; never use that as a device key (it would merge unrelated IPs).
        if bytes.len() != 6 || bytes.iter().all(|byte| *byte == 0) {
            return None;
        }
        let joined = bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<Vec<_>>()
            .join(":");
        normalize_mac(&joined)
    }

    fn interface_names() -> HashMap<u32, String> {
        let mut names = HashMap::new();
        let Ok(entries) = std::fs::read_dir("/sys/class/net") else {
            return names;
        };
        for entry in entries.flatten() {
            let Some(name) = entry.file_name().into_string().ok() else {
                continue;
            };
            let Ok(index) = std::fs::read_to_string(entry.path().join("ifindex")) else {
                continue;
            };
            if let Ok(index) = index.trim().parse::<u32>() {
                names.insert(index, name);
            }
        }
        names
    }
}

/// Current kernel neighbor entries; empty on non-Linux targets.
pub fn neighbors() -> Vec<Neighbor> {
    #[cfg(target_os = "linux")]
    {
        linux::neighbors()
    }
    #[cfg(not(target_os = "linux"))]
    {
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proc_net_arp_and_flags() {
        let table = "\
IP address       HW type     Flags       HW address            Mask     Device
192.168.1.10     0x1         0x2         AA:BB:CC:DD:EE:0F     *        eth0
192.168.1.11     0x1         0x0         00:00:00:00:00:00     *        wlan0
192.168.1.12     0x1         0x6         AA:BB:CC:DD:EE:10     *        eth0
not a neighbor line
192.168.1.13     0x1         0x2         not-a-mac             *        eth0
";
        let neighbors = parse_arp_table(table);
        assert_eq!(neighbors.len(), 4);
        assert_eq!(
            neighbors[0].ip,
            "192.168.1.10".parse::<std::net::IpAddr>().expect("ip")
        );
        assert_eq!(neighbors[0].mac.as_deref(), Some("aa:bb:cc:dd:ee:0f"));
        assert_eq!(neighbors[0].interface.as_deref(), Some("eth0"));
        assert!(neighbors[0].online);
        assert_eq!(neighbors[1].mac, None);
        assert!(!neighbors[1].online);
        // Complete + permanent (0x6) still counts as online.
        assert!(neighbors[2].online);
        assert_eq!(neighbors[2].mac.as_deref(), Some("aa:bb:cc:dd:ee:10"));
        // Invalid MAC is dropped, the IP entry remains.
        assert_eq!(neighbors[3].mac, None);
        assert!(neighbors[3].online);
    }

    #[test]
    fn empty_or_header_only_arp_table_yields_nothing() {
        assert!(parse_arp_table("").is_empty());
        let header =
            "IP address       HW type     Flags       HW address            Mask     Device\n";
        assert!(parse_arp_table(header).is_empty());
    }
}
