//! DHCPv4 wire handling: defensive decode of client messages and encoding of
//! server replies. `dhcproto` does the wire parsing/encoding; client options
//! are filtered to the small set the server consumes before decoding, because
//! dhcproto's full option decoder has debug assertions and length underflows on
//! hostile option payloads that must never panic the server.

use std::net::Ipv4Addr;

use dhcproto::v4::{
    self, Decodable, DhcpOption, Encodable, HType, Message, MessageType, Opcode, OptionCode,
};

use super::settings::{DhcpSettings, sanitize_client_hostname};

/// Options the server reads: hostname, requested IP, message type, server id.
const CONSUMED_OPTIONS: [u8; 4] = [12, 50, 53, 54];

/// Validates BOOTP/DHCP framing and decodes only the consumed options.
pub(crate) fn decode_request(bytes: &[u8]) -> Option<Message> {
    let filtered = filter_options(bytes)?;
    let request = Message::from_bytes(&filtered).ok()?;
    if request.opcode() != Opcode::BootRequest {
        return None;
    }
    Some(request)
}

/// Walks the option TLVs, rejects malformed framing, drops options the server
/// does not consume and terminates the list with END.
fn filter_options(bytes: &[u8]) -> Option<Vec<u8>> {
    if bytes.len() < 240 || bytes.get(236..240) != Some(&v4::MAGIC[..]) {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len().min(1500));
    out.extend_from_slice(bytes.get(..240)?);
    let mut rest = bytes.get(240..)?;
    while let Some((&code, tail)) = rest.split_first() {
        rest = tail;
        match code {
            0 => continue,
            255 => break,
            _ => {}
        }
        let (&length, tail) = rest.split_first()?;
        let length = usize::from(length);
        if tail.len() < length {
            return None;
        }
        let (value, tail) = tail.split_at(length);
        rest = tail;
        if CONSUMED_OPTIONS.contains(&code) {
            out.push(code);
            out.push(length as u8);
            out.extend_from_slice(value);
        }
    }
    out.push(255);
    Some(out)
}

/// Six-byte Ethernet hardware address as lowercase colon-separated hex.
pub(crate) fn client_mac(request: &Message) -> Option<String> {
    if request.htype() != HType::Eth || request.hlen() != 6 {
        return None;
    }
    let [a, b, c, d, e, f]: [u8; 6] = request.chaddr().try_into().ok()?;
    Some(format!("{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{f:02x}"))
}

pub(crate) fn requested_ip(request: &Message) -> Option<Ipv4Addr> {
    match request.opts().get(OptionCode::RequestedIpAddress) {
        Some(DhcpOption::RequestedIpAddress(ip)) if !ip.is_unspecified() => Some(*ip),
        _ => None,
    }
}

pub(crate) fn server_identifier(request: &Message) -> Option<Ipv4Addr> {
    match request.opts().get(OptionCode::ServerIdentifier) {
        Some(DhcpOption::ServerIdentifier(ip)) => Some(*ip),
        _ => None,
    }
}

pub(crate) fn requested_hostname(request: &Message) -> Option<String> {
    match request.opts().get(OptionCode::Hostname) {
        Some(DhcpOption::Hostname(raw)) => sanitize_client_hostname(raw),
        _ => None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReplyKind {
    Offer,
    AckLease,
    AckInform,
    Nak,
}

/// Builds the reply bytes; `assigned` is the offered/acknowledged address.
pub(crate) fn encode_reply(
    settings: &DhcpSettings,
    server_id: Ipv4Addr,
    request: &Message,
    kind: ReplyKind,
    assigned: Ipv4Addr,
) -> Option<Vec<u8>> {
    let mut message = Message::default();
    message
        .set_opcode(Opcode::BootReply)
        .set_htype(request.htype())
        .set_chaddr(request.chaddr())
        .set_xid(request.xid())
        .set_flags(request.flags())
        .set_ciaddr(request.ciaddr())
        .set_giaddr(request.giaddr());
    let yiaddr = match kind {
        ReplyKind::Offer | ReplyKind::AckLease => assigned,
        ReplyKind::AckInform | ReplyKind::Nak => Ipv4Addr::UNSPECIFIED,
    };
    message.set_yiaddr(yiaddr);

    let options = message.opts_mut();
    let msg_type = match kind {
        ReplyKind::Offer => MessageType::Offer,
        ReplyKind::AckLease | ReplyKind::AckInform => MessageType::Ack,
        ReplyKind::Nak => MessageType::Nak,
    };
    options.insert(DhcpOption::MessageType(msg_type));
    options.insert(DhcpOption::ServerIdentifier(server_id));
    if kind == ReplyKind::Nak {
        options.insert(DhcpOption::Message(
            "requested address not available".to_string(),
        ));
    } else {
        if kind != ReplyKind::AckInform {
            let lease = settings.lease_time_secs;
            options.insert(DhcpOption::AddressLeaseTime(lease));
            options.insert(DhcpOption::Renewal(lease / 2));
            options.insert(DhcpOption::Rebinding(lease * 7 / 8));
        }
        options.insert(DhcpOption::SubnetMask(settings.subnet_mask));
        if let Some(gateway) = settings.gateway {
            options.insert(DhcpOption::Router(vec![gateway]));
        }
        options.insert(DhcpOption::DomainNameServer(
            settings.advertised_dns(server_id),
        ));
    }

    let mut bytes = message.to_vec().ok()?;
    if bytes.len() < v4::MIN_PACKET_SIZE {
        bytes.resize(v4::MIN_PACKET_SIZE, 0);
    }
    Some(bytes)
}

pub(crate) fn flag_broadcast(request: &Message) -> bool {
    request.flags().broadcast()
}
