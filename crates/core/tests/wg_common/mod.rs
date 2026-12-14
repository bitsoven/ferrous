//! Shared WireGuard client harness for the integration tests.
#![allow(dead_code)]

use std::net::{Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use boringtun::noise::{Tunn, TunnResult};
use etherparse::{NetSlice, PacketBuilder, SlicedPacket, TransportSlice};
use hickory_proto::op::{Message, MessageType, OpCode, Query};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{Name, RData, RecordType};
use tokio::net::UdpSocket;
use tokio::time::timeout;

pub const DNS_IP: Ipv4Addr = Ipv4Addr::new(10, 64, 0, 1);
pub const CLIENT_IP: Ipv4Addr = Ipv4Addr::new(10, 64, 0, 2);

pub fn decode_key(bytes: &str) -> [u8; 32] {
    B64.decode(bytes.trim())
        .expect("base64 key")
        .try_into()
        .expect("32-byte key")
}

pub async fn handshake(client: &mut UdpSocket, tun: &mut Tunn, server: SocketAddr) {
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut out = vec![0u8; 2048];
    let mut input = vec![0u8; 2048];
    let mut force_resend = false;
    loop {
        assert!(Instant::now() < deadline, "handshake timed out");
        match tun.format_handshake_initiation(&mut out, force_resend) {
            TunnResult::WriteToNetwork(packet) => {
                client.send_to(packet, server).await.expect("send init");
            }
            TunnResult::Done => {}
            other => panic!("unexpected handshake initiation: {other:?}"),
        }
        force_resend = true;
        let wait_until = (Instant::now() + Duration::from_millis(50)).min(deadline);
        loop {
            let remaining = wait_until.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            let Ok(Ok((len, from))) = timeout(remaining, client.recv_from(&mut input)).await else {
                break;
            };
            assert_eq!(from, server);
            match tun.decapsulate(None, &input[..len], &mut out) {
                TunnResult::WriteToNetwork(keepalive) => {
                    client.send_to(keepalive, server).await.expect("keepalive");
                    loop {
                        match tun.decapsulate(None, &[], &mut out) {
                            TunnResult::WriteToNetwork(packet) => {
                                client.send_to(packet, server).await.expect("flush");
                            }
                            TunnResult::Err(err) => panic!("queue flush failed: {err:?}"),
                            _ => break,
                        }
                    }
                    return;
                }
                TunnResult::Err(_) | TunnResult::Done => continue,
                other => panic!("unexpected handshake response: {other:?}"),
            }
        }
    }
}

pub fn dns_query_packet(id: u16, name: &str) -> Vec<u8> {
    let mut message = Message::new(id, MessageType::Query, OpCode::Query);
    message.add_query(Query::query(
        Name::from_ascii(name).expect("name"),
        RecordType::A,
    ));
    let query = message.to_vec().expect("query encodes");
    let builder = PacketBuilder::ipv4(CLIENT_IP.octets(), DNS_IP.octets(), 64).udp(53_000, 53);
    let mut packet = Vec::with_capacity(builder.size(query.len()));
    builder.write(&mut packet, &query).expect("packet");
    packet
}

/// Sends a query and returns the inner answer packet, or None on timeout.
pub async fn try_query(
    client: &mut UdpSocket,
    tun: &mut Tunn,
    server: SocketAddr,
    inner: &[u8],
    wait: Duration,
) -> Option<Vec<u8>> {
    let mut out = vec![0u8; 4096];
    let mut input = vec![0u8; 4096];
    match tun.encapsulate(inner, &mut out) {
        TunnResult::WriteToNetwork(packet) => {
            client.send_to(packet, server).await.expect("send query");
        }
        other => panic!("unexpected encapsulate result: {other:?}"),
    }
    let deadline = Instant::now() + wait;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return None;
        }
        let Ok(Ok((len, from))) = timeout(remaining, client.recv_from(&mut input)).await else {
            return None;
        };
        if from != server {
            continue;
        }
        match tun.decapsulate(None, &input[..len], &mut out) {
            TunnResult::WriteToTunnelV4(packet, _) => return Some(packet.to_vec()),
            TunnResult::WriteToNetwork(packet) => {
                client.send_to(packet, server).await.expect("send");
            }
            TunnResult::Err(_) | TunnResult::Done => {}
            other => panic!("unexpected decapsulate result: {other:?}"),
        }
    }
}

pub fn answer_ip(inner: &[u8]) -> Ipv4Addr {
    let sliced = SlicedPacket::from_ip(inner).expect("reply is not IP");
    let Some(NetSlice::Ipv4(ip)) = sliced.net else {
        panic!("reply is not IPv4");
    };
    assert_eq!(ip.header().source_addr(), DNS_IP);
    assert_eq!(ip.header().destination_addr(), CLIENT_IP);
    let Some(TransportSlice::Udp(udp)) = sliced.transport else {
        panic!("reply is not UDP");
    };
    let message = Message::from_vec(udp.payload()).expect("reply is not DNS");
    assert_eq!(message.metadata.message_type, MessageType::Response);
    match message.answers.first().map(|record| &record.data) {
        Some(RData::A(A(ip))) => *ip,
        other => panic!("expected one A answer, got {other:?}"),
    }
}
