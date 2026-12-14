//! Phase 5 end to end: a real WireGuard client (boringtun) handshakes with the
//! embedded endpoint and its DNS queries go through the normal filter/Guardian
//! path, identified by its tunnel IP.

mod common;

use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use etherparse::{NetSlice, PacketBuilder, SlicedPacket, TransportSlice};
use ferrous_core::config::{ListSource, WireguardConfig as ConfigWg, WireguardPeer as ConfigPeer};
use hickory_proto::op::{Message, MessageType, OpCode, Query};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{Name, RData, RecordType};
use serde_json::json;
use tokio::net::UdpSocket;
use tokio::time::timeout;

const DNS_IP: Ipv4Addr = Ipv4Addr::new(10, 64, 0, 1);
const CLIENT_IP: Ipv4Addr = Ipv4Addr::new(10, 64, 0, 2);

fn temp_path(tag: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!("ferrous-wg-{tag}-{}.db", std::process::id()));
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
    }
    path
}

fn public_key(seed: [u8; 32]) -> [u8; 32] {
    PublicKey::from(&StaticSecret::from(seed)).to_bytes()
}

fn wireguard_config(wg_addr: SocketAddr, client_public: [u8; 32]) -> ConfigWg {
    ConfigWg {
        listen: wg_addr,
        private_key: B64.encode([7u8; 32]),
        dns_ip: DNS_IP,
        peers: vec![ConfigPeer {
            public_key: B64.encode(client_public),
            tunnel_ip: CLIENT_IP,
            name: Some("Phone".to_string()),
            keepalive_secs: Some(25),
        }],
    }
}

async fn handshake(client: &mut UdpSocket, tun: &mut Tunn, server: SocketAddr) {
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
            other => panic!("unexpected handshake initiation result: {other:?}"),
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
                    client
                        .send_to(keepalive, server)
                        .await
                        .expect("send keepalive");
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
                other => panic!("unexpected handshake response result: {other:?}"),
            }
        }
    }
}

fn dns_query_packet(id: u16, name: &str) -> Vec<u8> {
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

async fn send_query(
    client: &mut UdpSocket,
    tun: &mut Tunn,
    server: SocketAddr,
    inner: &[u8],
) -> Vec<u8> {
    let mut out = vec![0u8; 4096];
    let mut input = vec![0u8; 4096];
    match tun.encapsulate(inner, &mut out) {
        TunnResult::WriteToNetwork(packet) => {
            client.send_to(packet, server).await.expect("send query");
        }
        other => panic!("unexpected encapsulate result: {other:?}"),
    }
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        assert!(!remaining.is_zero(), "timed out waiting for tunnel reply");
        let (len, from) = timeout(remaining, client.recv_from(&mut input))
            .await
            .expect("tunnel reply timeout")
            .expect("recv");
        assert_eq!(from, server);
        match tun.decapsulate(None, &input[..len], &mut out) {
            TunnResult::WriteToTunnelV4(packet, _) => return packet.to_vec(),
            TunnResult::WriteToNetwork(packet) => {
                client.send_to(packet, server).await.expect("send");
            }
            TunnResult::Err(_) | TunnResult::Done => {}
            other => panic!("unexpected decapsulate result: {other:?}"),
        }
    }
}

fn answer_ip(inner: &[u8]) -> Ipv4Addr {
    let sliced = SlicedPacket::from_ip(inner).expect("reply is not IP");
    let Some(NetSlice::Ipv4(ip)) = sliced.net else {
        panic!("reply is not IPv4");
    };
    assert_eq!(ip.header().source_addr(), DNS_IP);
    assert_eq!(ip.header().destination_addr(), CLIENT_IP);
    let Some(TransportSlice::Udp(udp)) = sliced.transport else {
        panic!("reply is not UDP");
    };
    assert_eq!(udp.source_port(), 53);
    let message = Message::from_vec(udp.payload()).expect("reply is not DNS");
    assert_eq!(message.metadata.message_type, MessageType::Response);
    match message.answers.first().map(|record| &record.data) {
        Some(RData::A(A(ip))) => *ip,
        other => panic!("expected one A answer, got {other:?}"),
    }
}

struct WgClient {
    socket: UdpSocket,
    tun: Tunn,
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tunnel_queries_are_filtered_and_identified_by_tunnel_ip() {
    let db = temp_path("state");
    let qlog = temp_path("log");
    let api_addr = common::free_tcp_port();
    let wg_addr = common::free_port();
    let ads_list = {
        let path = std::env::temp_dir().join(format!("ferrous-wg-ads-{}.txt", std::process::id()));
        std::fs::write(&path, "ads.example.com\n").expect("write list");
        path.to_string_lossy().into_owned()
    };

    let (upstream, _hits) = common::spawn_counting_sink_upstream();
    let (listen, _shutdown) = common::start_server(upstream, |config| {
        config.state_db = Some(db.clone());
        config.query_log = Some(qlog.clone());
        config.api_listen = Some(api_addr);
        config.wireguard = Some(wireguard_config(wg_addr, public_key([9u8; 32])));
        config.lists = vec![ListSource {
            url: ads_list,
            interval_hours: 24,
            format: "plain".to_string(),
            category: "ads".to_string(),
            action: "block".to_string(),
        }];
    })
    .await;

    let mut client = WgClient {
        socket: UdpSocket::bind("127.0.0.1:0").await.expect("client socket"),
        tun: Tunn::new(
            StaticSecret::from([9u8; 32]),
            PublicKey::from(&StaticSecret::from([7u8; 32])),
            None,
            Some(25),
            1,
            None,
        ),
    };
    handshake(&mut client.socket, &mut client.tun, wg_addr).await;

    // A blocked list applies through the tunnel exactly as on the LAN.
    let reply = send_query(
        &mut client.socket,
        &mut client.tun,
        wg_addr,
        &dns_query_packet(1, "ads.example.com."),
    )
    .await;
    assert_eq!(answer_ip(&reply), Ipv4Addr::UNSPECIFIED);

    // A clean name is forwarded to the upstream.
    let reply = send_query(
        &mut client.socket,
        &mut client.tun,
        wg_addr,
        &dns_query_packet(2, "clean.example.com."),
    )
    .await;
    assert_eq!(answer_ip(&reply), common::UPSTREAM_A);

    // Identity: a client row with the tunnel IP; pausing it cuts even clean
    // names through the tunnel, proving Guardian sees the tunnel identity.
    let http = reqwest::Client::new();
    let base = format!("http://{api_addr}");
    for _ in 0..60 {
        if http
            .get(format!("{base}/api/status"))
            .send()
            .await
            .is_ok_and(|response| response.status().is_success())
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let created: serde_json::Value = http
        .post(format!("{base}/api/clients"))
        .json(&json!({"name": "Phone", "ip": CLIENT_IP.to_string(), "listIds": []}))
        .send()
        .await
        .expect("create client")
        .json()
        .await
        .expect("client json");
    let client_id = created["id"].as_i64().expect("client id");
    let paused: serde_json::Value = http
        .patch(format!("{base}/api/clients/{client_id}"))
        .json(&json!({"paused": true}))
        .send()
        .await
        .expect("pause")
        .json()
        .await
        .expect("pause json");
    assert_eq!(paused["paused"], true);

    let reply = send_query(
        &mut client.socket,
        &mut client.tun,
        wg_addr,
        &dns_query_packet(3, "clean.example.com."),
    )
    .await;
    assert_eq!(
        answer_ip(&reply),
        Ipv4Addr::UNSPECIFIED,
        "per-client pause must apply through the tunnel"
    );

    let resumed: serde_json::Value = http
        .patch(format!("{base}/api/clients/{client_id}"))
        .json(&json!({"paused": false}))
        .send()
        .await
        .expect("resume")
        .json()
        .await
        .expect("resume json");
    assert_eq!(resumed["paused"], false);

    let reply = send_query(
        &mut client.socket,
        &mut client.tun,
        wg_addr,
        &dns_query_packet(4, "clean.example.com."),
    )
    .await;
    assert_eq!(
        answer_ip(&reply),
        common::UPSTREAM_A,
        "resume restores forwarding through the tunnel"
    );

    // The tunnel path logs identically to the LAN path.
    let mut total = 0;
    for _ in 0..60 {
        let page: serde_json::Value = http
            .get(format!("{base}/api/querylog?limit=20"))
            .send()
            .await
            .expect("log")
            .json()
            .await
            .expect("log json");
        total = page["total"].as_u64().unwrap_or(0);
        if total >= 4 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(total >= 4, "tunnel queries must be logged");

    let _ = listen;
    let _ = std::fs::remove_file(&db);
    let _ = std::fs::remove_file(&qlog);
}
