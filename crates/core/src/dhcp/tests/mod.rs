//! DHCP unit tests: pure protocol behavior and settings validation.

use std::net::{Ipv4Addr, SocketAddr};

use dhcproto::v4::{
    self, Decodable, DhcpOption, Encodable, Flags, HType, Message, MessageType, Opcode,
};
use ferrous_api::DhcpSettingsInput;

use super::core::{DhcpCore, HandleOutcome, LeaseChange, ReplyTarget};
use super::settings::DhcpSettings;
use crate::state::DhcpStaticLeaseRow;

mod hostile_tests;
mod protocol_tests;
mod settings_tests;

const MAC_A: [u8; 6] = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x0a];
const MAC_B: [u8; 6] = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x0b];
const SERVER: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 2);

fn ip(text: &str) -> Ipv4Addr {
    text.parse().expect("ipv4")
}

fn input() -> DhcpSettingsInput {
    DhcpSettingsInput {
        enabled: true,
        listen: "127.0.0.1:6767".into(),
        range_start: "192.168.1.100".into(),
        range_end: "192.168.1.110".into(),
        subnet_mask: "255.255.255.0".into(),
        gateway: "192.168.1.1".into(),
        lease_time_secs: 60,
        dns_servers: vec!["1.1.1.1".into()],
    }
}

fn settings() -> DhcpSettings {
    DhcpSettings::from_input(&input()).expect("valid settings")
}

fn core() -> DhcpCore {
    DhcpCore::new(settings(), SERVER, Vec::new(), Vec::new(), Vec::new())
}

fn static_lease(mac: &str, address: &str, hostname: Option<&str>) -> DhcpStaticLeaseRow {
    DhcpStaticLeaseRow {
        id: 1,
        mac: mac.into(),
        ip: ip(address),
        hostname: hostname.map(str::to_string),
    }
}

fn mac_hex(mac: [u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

fn base(mac: [u8; 6], xid: u32, message_type: MessageType) -> Message {
    let mut message = Message::default();
    message
        .set_opcode(Opcode::BootRequest)
        .set_htype(HType::Eth)
        .set_chaddr(&mac)
        .set_xid(xid);
    message
        .opts_mut()
        .insert(DhcpOption::MessageType(message_type));
    message
}

fn encode(message: &Message) -> Vec<u8> {
    message.to_vec().expect("encodes")
}

fn discover(mac: [u8; 6], xid: u32) -> Vec<u8> {
    encode(&base(mac, xid, MessageType::Discover))
}

fn discover_with(mac: [u8; 6], xid: u32, requested: Option<Ipv4Addr>, broadcast: bool) -> Vec<u8> {
    let mut message = base(mac, xid, MessageType::Discover);
    if let Some(requested) = requested {
        message
            .opts_mut()
            .insert(DhcpOption::RequestedIpAddress(requested));
    }
    if broadcast {
        message.set_flags(Flags::default().set_broadcast());
    }
    encode(&message)
}

fn request(mac: [u8; 6], xid: u32, requested: Ipv4Addr, server_id: Option<Ipv4Addr>) -> Vec<u8> {
    let mut message = base(mac, xid, MessageType::Request);
    message
        .opts_mut()
        .insert(DhcpOption::RequestedIpAddress(requested));
    if let Some(server_id) = server_id {
        message
            .opts_mut()
            .insert(DhcpOption::ServerIdentifier(server_id));
    }
    encode(&message)
}

fn renew(mac: [u8; 6], xid: u32, ciaddr: Ipv4Addr) -> Vec<u8> {
    let mut message = base(mac, xid, MessageType::Request);
    message.set_ciaddr(ciaddr);
    encode(&message)
}

fn release(mac: [u8; 6], xid: u32, ciaddr: Ipv4Addr, server_id: Ipv4Addr) -> Vec<u8> {
    let mut message = base(mac, xid, MessageType::Release);
    message.set_ciaddr(ciaddr);
    message
        .opts_mut()
        .insert(DhcpOption::ServerIdentifier(server_id));
    encode(&message)
}

fn decline(mac: [u8; 6], xid: u32, requested: Ipv4Addr) -> Vec<u8> {
    let mut message = base(mac, xid, MessageType::Decline);
    message
        .opts_mut()
        .insert(DhcpOption::RequestedIpAddress(requested));
    message.set_ciaddr(requested);
    encode(&message)
}

fn inform(mac: [u8; 6], xid: u32, ciaddr: Ipv4Addr) -> Vec<u8> {
    let mut message = base(mac, xid, MessageType::Inform);
    message.set_ciaddr(ciaddr);
    encode(&message)
}

fn client_addr() -> SocketAddr {
    SocketAddr::from((Ipv4Addr::UNSPECIFIED, 68))
}

fn reply_bytes(outcome: &HandleOutcome) -> Vec<u8> {
    outcome.reply.as_ref().expect("reply").bytes.clone()
}

fn decode(bytes: &[u8]) -> Message {
    Message::from_bytes(bytes).expect("reply decodes")
}

fn option_address(message: &Message, code: v4::OptionCode) -> Option<Ipv4Addr> {
    match message.opts().get(code) {
        Some(DhcpOption::ServerIdentifier(ip))
        | Some(DhcpOption::RequestedIpAddress(ip))
        | Some(DhcpOption::SubnetMask(ip)) => Some(*ip),
        _ => None,
    }
}

fn option_u32(message: &Message, code: v4::OptionCode) -> Option<u32> {
    match message.opts().get(code) {
        Some(DhcpOption::AddressLeaseTime(value))
        | Some(DhcpOption::Renewal(value))
        | Some(DhcpOption::Rebinding(value)) => Some(*value),
        _ => None,
    }
}

fn option_ips(message: &Message, code: v4::OptionCode) -> Vec<Ipv4Addr> {
    match message.opts().get(code) {
        Some(DhcpOption::Router(ips)) | Some(DhcpOption::DomainNameServer(ips)) => ips.clone(),
        _ => Vec::new(),
    }
}

fn upsert(outcome: HandleOutcome) -> LeaseChange {
    outcome.change.expect("lease change")
}
