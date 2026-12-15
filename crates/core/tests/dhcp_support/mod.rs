//! Shared DHCP integration-test helpers.

use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use dhcproto::v4::{
    Decodable, DhcpOption, Encodable, Flags, HType, Message, MessageType, Opcode, OptionCode,
};
use serde_json::{Value, json};
use tokio::net::UdpSocket;

use super::common;

pub(super) const MAC_CLIENT: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x31];
pub(super) const MAC_STATIC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x32];

pub(super) fn mac_text(mac: [u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

pub(super) fn temp_path(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos())
        .unwrap_or(0);
    std::env::temp_dir().join(format!(
        "ferrous-dhcp-api-{tag}-{}-{nanos}.db",
        std::process::id()
    ))
}

pub(super) async fn json_of(response: reqwest::Response) -> Value {
    let status = response.status();
    let text = response.text().await.expect("body");
    assert!(status.is_success(), "unexpected HTTP {status}: {text}");
    serde_json::from_str(&text).unwrap_or_else(|_| panic!("not json: {text}"))
}

pub(super) async fn wait_for_api(http: &reqwest::Client, base: &str) -> Value {
    for _ in 0..80 {
        if let Ok(response) = http.get(format!("{base}/api/dhcp")).send().await
            && response.status().is_success()
        {
            return response.json().await.expect("dhcp json");
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("admin API never became ready");
}

pub(super) async fn start(db: &Path, api_addr: SocketAddr) -> tokio::sync::oneshot::Sender<()> {
    let (upstream, _hits) = common::spawn_counting_sink_upstream();
    let db = db.to_path_buf();
    let (_listen, shutdown) = common::start_server(upstream, move |config| {
        config.state_db = Some(db);
        config.api_listen = Some(api_addr);
    })
    .await;
    shutdown
}

pub(super) fn settings_body(listen: SocketAddr) -> Value {
    json!({
        "enabled": true,
        "listen": listen.to_string(),
        "rangeStart": "10.0.0.100",
        "rangeEnd": "10.0.0.110",
        "subnetMask": "255.255.255.0",
        "gateway": "10.0.0.1",
        "leaseTimeSecs": 3600,
        "dnsServers": [],
    })
}

pub(super) fn base_message(mac: [u8; 6], xid: u32, message_type: MessageType) -> Message {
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

pub(super) fn discover(mac: [u8; 6], xid: u32, hostname: &str, broadcast: bool) -> Vec<u8> {
    let mut message = base_message(mac, xid, MessageType::Discover);
    message
        .opts_mut()
        .insert(DhcpOption::Hostname(hostname.to_string()));
    if broadcast {
        message.set_flags(Flags::default().set_broadcast());
    }
    message.to_vec().expect("encode discover")
}

pub(super) fn request(
    mac: [u8; 6],
    xid: u32,
    address: Ipv4Addr,
    server_id: Ipv4Addr,
    hostname: &str,
) -> Vec<u8> {
    let mut message = base_message(mac, xid, MessageType::Request);
    message
        .opts_mut()
        .insert(DhcpOption::RequestedIpAddress(address));
    message
        .opts_mut()
        .insert(DhcpOption::ServerIdentifier(server_id));
    message
        .opts_mut()
        .insert(DhcpOption::Hostname(hostname.to_string()));
    message.to_vec().expect("encode request")
}

pub(super) fn release(mac: [u8; 6], xid: u32, address: Ipv4Addr, server_id: Ipv4Addr) -> Vec<u8> {
    let mut message = base_message(mac, xid, MessageType::Release);
    message.set_ciaddr(address);
    message
        .opts_mut()
        .insert(DhcpOption::ServerIdentifier(server_id));
    message.to_vec().expect("encode release")
}

pub(super) async fn exchange(socket: &UdpSocket, server: SocketAddr, payload: &[u8]) -> Message {
    let expected = Message::from_bytes(payload).expect("request decodes").xid();
    socket.send_to(payload, server).await.expect("send");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let mut buffer = [0u8; 2048];
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        let (read, _) = tokio::time::timeout(remaining, socket.recv_from(&mut buffer))
            .await
            .expect("timed out waiting for DHCP reply")
            .expect("recv");
        let reply = Message::from_bytes(&buffer[..read]).expect("reply decodes");
        if reply.xid() == expected {
            return reply;
        }
    }
}

pub(super) fn option_address(message: &Message, code: OptionCode) -> Option<Ipv4Addr> {
    match message.opts().get(code) {
        Some(DhcpOption::ServerIdentifier(ip))
        | Some(DhcpOption::RequestedIpAddress(ip))
        | Some(DhcpOption::SubnetMask(ip)) => Some(*ip),
        _ => None,
    }
}

pub(super) async fn wait_for_device(http: &reqwest::Client, base: &str, key: &str) -> Value {
    for _ in 0..80 {
        let devices = json_of(
            http.get(format!("{base}/api/devices"))
                .send()
                .await
                .expect("devices"),
        )
        .await;
        if let Some(device) = devices
            .as_array()
            .and_then(|devices| devices.iter().find(|device| device["key"] == key))
        {
            return device.clone();
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("device {key} never appeared");
}
