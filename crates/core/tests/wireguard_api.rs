//! Live WireGuard peer management: add a peer through the API, connect with the
//! generated key, and verify disable/delete take effect without a restart.

mod common;

use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use etherparse::{NetSlice, PacketBuilder, SlicedPacket, TransportSlice};
use ferrous_core::config::{ListSource, WireguardConfig as ConfigWg};
use hickory_proto::op::{Message, MessageType, OpCode, Query};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{Name, RData, RecordType};
use serde_json::{Value, json};
use tokio::net::UdpSocket;
use tokio::time::timeout;

const DNS_IP: Ipv4Addr = Ipv4Addr::new(10, 64, 0, 1);
const CLIENT_IP: Ipv4Addr = Ipv4Addr::new(10, 64, 0, 2);

fn temp_path(tag: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!("ferrous-wgapi-{tag}-{}.db", std::process::id()));
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
    }
    path
}

async fn wait_for_api(client: &reqwest::Client, base: &str) {
    for _ in 0..60 {
        if let Ok(response) = client.get(format!("{base}/api/auth/session")).send().await
            && response.status().is_success()
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("admin API never became ready");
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

/// Returns the inner IPv4 packet of the DNS answer, or None on timeout.
async fn try_query(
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

fn answer_ip(inner: &[u8]) -> Ipv4Addr {
    let sliced = SlicedPacket::from_ip(inner).expect("reply is not IP");
    let Some(NetSlice::Ipv4(ip)) = sliced.net else {
        panic!("reply is not IPv4");
    };
    assert_eq!(ip.header().source_addr(), DNS_IP);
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

fn key(bytes: &str) -> [u8; 32] {
    B64.decode(bytes.trim())
        .expect("base64 key")
        .try_into()
        .expect("32-byte key")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn peer_added_via_api_connects_and_disable_delete_apply_live() {
    let db = temp_path("state");
    let api_addr = common::free_tcp_port();
    let wg_addr = common::free_port();
    let ads_list = {
        let path =
            std::env::temp_dir().join(format!("ferrous-wgapi-ads-{}.txt", std::process::id()));
        std::fs::write(&path, "ads.example.com\n").expect("write list");
        path.to_string_lossy().into_owned()
    };

    let (upstream, _) = common::spawn_counting_sink_upstream();
    let (listen, _shutdown) = common::start_server(upstream, |config| {
        config.state_db = Some(db.clone());
        config.api_listen = Some(api_addr);
        config.wireguard = Some(ConfigWg {
            listen: wg_addr,
            private_key: B64.encode([7u8; 32]),
            dns_ip: DNS_IP,
            peers: Vec::new(),
        });
        config.lists = vec![ListSource {
            url: ads_list,
            interval_hours: 24,
            format: "plain".to_string(),
            category: "ads".to_string(),
            action: "block".to_string(),
        }];
    })
    .await;

    let http = reqwest::Client::new();
    let base = format!("http://{api_addr}");
    wait_for_api(&http, &base).await;

    let view: Value = http
        .get(format!("{base}/api/wireguard"))
        .send()
        .await
        .expect("wireguard view")
        .json()
        .await
        .expect("json");
    assert_eq!(view["enabled"], true);
    assert_eq!(view["dnsIp"], DNS_IP.to_string());
    let server_public = key(view["serverPublicKey"].as_str().expect("server key"));

    let created: Value = http
        .post(format!("{base}/api/wireguard/peers"))
        .json(&json!({
            "name": "Phone",
            "tunnelIp": CLIENT_IP.to_string(),
            "keepaliveSecs": 25,
            "endpoint": "vpn.example.com:51820"
        }))
        .send()
        .await
        .expect("create peer")
        .json()
        .await
        .expect("json");
    let peer_id = created["peer"]["id"].as_i64().expect("peer id");
    assert_eq!(created["peer"]["tunnelIp"], CLIENT_IP.to_string());
    assert_eq!(created["peer"]["clientConfigured"], false);
    assert!(
        created["clientConfig"]
            .as_str()
            .expect("client config")
            .contains("[Interface]")
    );
    let client_private = key(created["privateKey"].as_str().expect("private key"));

    let mut client = UdpSocket::bind("127.0.0.1:0").await.expect("client socket");
    let mut tun = Tunn::new(
        StaticSecret::from(client_private),
        PublicKey::from(server_public),
        None,
        Some(25),
        1,
        None,
    );
    handshake(&mut client, &mut tun, wg_addr).await;

    let reply = try_query(
        &mut client,
        &mut tun,
        wg_addr,
        &dns_query_packet(1, "ads.example.com."),
        Duration::from_secs(3),
    )
    .await
    .expect("blocked answer through a freshly added peer");
    assert_eq!(answer_ip(&reply), Ipv4Addr::UNSPECIFIED);

    let reply = try_query(
        &mut client,
        &mut tun,
        wg_addr,
        &dns_query_packet(2, "clean.example.com."),
        Duration::from_secs(3),
    )
    .await
    .expect("forwarded answer through a freshly added peer");
    assert_eq!(answer_ip(&reply), common::UPSTREAM_A);

    // Disabling the peer drops its tunnel immediately (no restart).
    let patched: Value = http
        .patch(format!("{base}/api/wireguard/peers/{peer_id}"))
        .json(&json!({"enabled": false}))
        .send()
        .await
        .expect("disable peer")
        .json()
        .await
        .expect("json");
    assert_eq!(patched["enabled"], false);
    let silent = try_query(
        &mut client,
        &mut tun,
        wg_addr,
        &dns_query_packet(3, "ads.example.com."),
        Duration::from_millis(800),
    )
    .await;
    assert!(silent.is_none(), "disabled peer must stop answering");

    // Re-enable: a fresh handshake works again.
    http.patch(format!("{base}/api/wireguard/peers/{peer_id}"))
        .json(&json!({"enabled": true}))
        .send()
        .await
        .expect("enable peer");
    handshake(&mut client, &mut tun, wg_addr).await;
    let reply = try_query(
        &mut client,
        &mut tun,
        wg_addr,
        &dns_query_packet(4, "ads.example.com."),
        Duration::from_secs(3),
    )
    .await
    .expect("re-enabled peer answers again");
    assert_eq!(answer_ip(&reply), Ipv4Addr::UNSPECIFIED);

    // Deleting the peer removes it from the endpoint and the list.
    assert_eq!(
        http.delete(format!("{base}/api/wireguard/peers/{peer_id}"))
            .send()
            .await
            .expect("delete peer")
            .status(),
        200
    );
    let view: Value = http
        .get(format!("{base}/api/wireguard"))
        .send()
        .await
        .expect("view after delete")
        .json()
        .await
        .expect("json");
    assert_eq!(view["peers"].as_array().expect("peers").len(), 0);

    let _ = listen;
    let _ = std::fs::remove_file(&db);
}
