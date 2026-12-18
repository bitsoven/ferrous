//! Best-effort LAN hostname discovery: mDNS PTR, NetBIOS NBSTAT and the
//! default gateway used as a reverse-DNS fallback.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use hickory_proto::op::Message;
use hickory_proto::rr::RData;
use hickory_proto::rr::rdata::PTR;
use tokio::net::UdpSocket;

const PROBE_TIMEOUT: Duration = Duration::from_millis(600);
const MDNS_PORT: u16 = 5353;
const NETBIOS_PORT: u16 = 137;

pub(super) fn clean_hostname(raw: &str) -> Option<String> {
    let host = raw.trim().trim_end_matches('.');
    if host.is_empty() || host.len() > 253 || host.parse::<IpAddr>().is_ok() {
        return None;
    }
    let valid = host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    });
    valid.then(|| host.to_string())
}

/// Default IPv4 gateway from Linux `/proc/net/route`, if present.
pub(super) fn default_gateway_v4() -> Option<Ipv4Addr> {
    let text = std::fs::read_to_string("/proc/net/route").ok()?;
    parse_default_gateway(&text)
}

fn parse_default_gateway(text: &str) -> Option<Ipv4Addr> {
    let mut best: Option<(u32, Ipv4Addr)> = None;
    for line in text.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 8 || fields[1] != "00000000" || fields[7] != "00000000" {
            continue;
        }
        let Ok(flags) = u32::from_str_radix(fields[3], 16) else {
            continue;
        };
        if flags & 0x1 == 0 {
            continue;
        }
        let Ok(raw) = u32::from_str_radix(fields[2], 16) else {
            continue;
        };
        let gateway = Ipv4Addr::from(raw.to_le_bytes());
        if gateway.is_unspecified() || gateway.is_loopback() {
            continue;
        }
        let metric = fields[6].parse::<u32>().unwrap_or(u32::MAX);
        if best.as_ref().is_none_or(|(known, _)| metric < *known) {
            best = Some((metric, gateway));
        }
    }
    best.map(|(_, gateway)| gateway)
}

fn ptr_target(message: &Message, reverse_name: &str) -> Option<String> {
    let wanted = reverse_name.trim_end_matches('.');
    message.answers.iter().find_map(|record| {
        let owner = record.name.to_ascii();
        if !owner.trim_end_matches('.').eq_ignore_ascii_case(wanted) {
            return None;
        }
        match &record.data {
            RData::PTR(PTR(name)) => clean_hostname(&name.to_ascii()),
            _ => None,
        }
    })
}

fn mdns_query(reverse_name: &str) -> Option<Vec<u8>> {
    let mut out = vec![0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in reverse_name.trim_end_matches('.').split('.') {
        let bytes = label.as_bytes();
        if bytes.is_empty() || bytes.len() > 63 {
            return None;
        }
        out.push(bytes.len() as u8);
        out.extend_from_slice(bytes);
    }
    out.push(0);
    // QTYPE=PTR, QCLASS=IN with the mDNS unicast-response (QU) bit.
    out.extend_from_slice(&[0x00, 0x0c, 0x80, 0x01]);
    Some(out)
}

pub(super) async fn lookup_mdns(ip: IpAddr) -> Option<String> {
    let reverse = super::ptr::reverse_name(ip);
    let query = mdns_query(&reverse)?;
    let bind: SocketAddr = if ip.is_ipv4() {
        SocketAddr::from(([0, 0, 0, 0], 0))
    } else {
        SocketAddr::from(([0u16; 8], 0))
    };
    let socket = UdpSocket::bind(bind).await.ok()?;
    socket
        .send_to(&query, SocketAddr::new(ip, MDNS_PORT))
        .await
        .ok()?;
    let mut buffer = [0u8; 4096];
    let (read, _) = tokio::time::timeout(PROBE_TIMEOUT, socket.recv_from(&mut buffer))
        .await
        .ok()?
        .ok()?;
    let message = Message::from_vec(&buffer[..read]).ok()?;
    ptr_target(&message, &reverse)
}

fn netbios_query() -> [u8; 50] {
    let mut out = [0u8; 50];
    out[0] = 0x12;
    out[1] = 0x34;
    out[5] = 0x01; // QDCOUNT = 1
    out[12] = 0x20;
    out[13] = b'C';
    out[14] = b'K';
    out[15..45].fill(b'A');
    out[45] = 0x00;
    out[46] = 0x00;
    out[47] = 0x21; // NBSTAT
    out[48] = 0x00;
    out[49] = 0x01;
    out
}

fn skip_name(bytes: &[u8], mut pos: usize) -> Option<usize> {
    loop {
        let len = *bytes.get(pos)?;
        match len {
            0 => return Some(pos + 1),
            0xc0..=0xff => return Some(pos + 2),
            1..=63 => pos += 1 + usize::from(len),
            _ => return None,
        }
        if pos > bytes.len() {
            return None;
        }
    }
}

fn parse_nbstat_response(bytes: &[u8], expected_id: u16) -> Option<String> {
    if bytes.len() < 12 || u16::from_be_bytes([bytes[0], bytes[1]]) != expected_id {
        return None;
    }
    let flags = u16::from_be_bytes([bytes[2], bytes[3]]);
    if flags & 0x8000 == 0 {
        return None;
    }
    let questions = usize::from(u16::from_be_bytes([bytes[4], bytes[5]]));
    let answers = usize::from(u16::from_be_bytes([bytes[6], bytes[7]]));
    let mut pos = 12;
    for _ in 0..questions {
        pos = skip_name(bytes, pos)?;
        pos = pos.checked_add(4)?;
        if pos > bytes.len() {
            return None;
        }
    }
    let mut fallback = None;
    for _ in 0..answers {
        pos = skip_name(bytes, pos)?;
        if pos + 10 > bytes.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([bytes[pos], bytes[pos + 1]]);
        let rclass = u16::from_be_bytes([bytes[pos + 2], bytes[pos + 3]]);
        let rdlen = usize::from(u16::from_be_bytes([bytes[pos + 8], bytes[pos + 9]]));
        pos += 10;
        let rdata = bytes.get(pos..pos + rdlen)?;
        pos += rdlen;
        if rtype != 0x0021 || rclass != 1 {
            continue;
        }
        let count = usize::from(*rdata.first()?);
        if rdata.len() < 1 + count.saturating_mul(18) {
            continue;
        }
        for index in 0..count {
            let entry = &rdata[1 + index * 18..1 + (index + 1) * 18];
            let raw = std::str::from_utf8(&entry[..15]).unwrap_or("").trim();
            if raw.is_empty() {
                continue;
            }
            if entry[15] == 0x00 {
                return clean_hostname(raw);
            }
            if fallback.is_none() {
                fallback = Some(raw.to_string());
            }
        }
    }
    fallback.and_then(|name| clean_hostname(&name))
}

pub(super) async fn lookup_netbios(ip: IpAddr) -> Option<String> {
    let IpAddr::V4(v4) = ip else {
        return None;
    };
    let socket = UdpSocket::bind("0.0.0.0:0").await.ok()?;
    socket
        .send_to(&netbios_query(), SocketAddr::from((v4, NETBIOS_PORT)))
        .await
        .ok()?;
    let mut buffer = [0u8; 2048];
    let (read, _) = tokio::time::timeout(PROBE_TIMEOUT, socket.recv_from(&mut buffer))
        .await
        .ok()?
        .ok()?;
    parse_nbstat_response(&buffer[..read], 0x1234)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_default_gateway_from_proc_route() {
        let text = "\
Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT
eth0\t00000000\t0101A8C0\t0003\t0\t0\t0\t00000000\t0\t0\t0
eth0\t0001A8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0
";
        assert_eq!(
            parse_default_gateway(text),
            Some(Ipv4Addr::new(192, 168, 1, 1))
        );
        assert_eq!(parse_default_gateway("Iface\tDestination\n"), None);
    }

    #[test]
    fn mdns_query_has_qu_bit_and_ptr_type() {
        let query = mdns_query("25.1.168.192.in-addr.arpa.").expect("query");
        assert_eq!(&query[query.len() - 4..], &[0x00, 0x0c, 0x80, 0x01]);
    }

    #[test]
    fn parses_mdns_ptr_response() {
        // Captured from macOS responding to a unicast mDNS PTR query for
        // 192.168.1.160; the answer is Hexackerus.local.
        let bytes = hex_decode(
            "000084000001000100000001033136300131033136380331393207696e2d61646472046172706100000c8001c00c000c00010000000a00120a48657861636b65727573056c6f63616c000a48657861636b657275730c5f6465766963652d696e666f045f746370c043001000010000000a00220d6d6f64656c3d4d616331332c310a6f7378766572733d32360869636f6c6f723d30",
        )
        .expect("hex");
        let message = Message::from_vec(&bytes).expect("mdns parse");
        assert_eq!(
            ptr_target(&message, "160.1.168.192.in-addr.arpa.").as_deref(),
            Some("Hexackerus.local")
        );
    }

    #[test]
    fn parses_netbios_nbstat_response() {
        let mut bytes = vec![
            0x12, 0x34, 0x84, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        ];
        bytes.extend_from_slice(&netbios_query()[12..]);
        bytes.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x21, 0x00, 0x01, 0, 0, 0, 0x3c]);
        let mut rdata = vec![1u8];
        let mut entry = [b' '; 18];
        entry[..9].copy_from_slice(b"OFFICE-PC");
        entry[15] = 0x00;
        entry[16] = 0x04;
        entry[17] = 0x00;
        rdata.extend_from_slice(&entry);
        bytes.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        bytes.extend_from_slice(&rdata);
        assert_eq!(
            parse_nbstat_response(&bytes, 0x1234).as_deref(),
            Some("OFFICE-PC")
        );
        assert_eq!(parse_nbstat_response(&bytes, 0x9999), None);
    }

    fn hex_decode(text: &str) -> Option<Vec<u8>> {
        let bytes = text.as_bytes();
        if !bytes.len().is_multiple_of(2) {
            return None;
        }
        (0..bytes.len() / 2)
            .map(|i| u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).ok())
            .collect()
    }
}
