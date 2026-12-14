//! Live WireGuard peer management: add a peer through the API, connect with the
//! generated key, and verify disable/delete take effect without a restart.

mod common;
mod wg_common;

use std::path::PathBuf;
use std::time::Duration;

use boringtun::noise::Tunn;
use boringtun::x25519::{PublicKey, StaticSecret};
use ferrous_core::config::{ListSource, WireguardConfig as ConfigWg};
use serde_json::{Value, json};
use tokio::net::UdpSocket;
use wg_common::{CLIENT_IP, DNS_IP, answer_ip, decode_key, dns_query_packet, handshake, try_query};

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
            private_key: base64::Engine::encode(
                &base64::engine::general_purpose::STANDARD,
                [7u8; 32],
            ),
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
    assert_eq!(view["configured"], true);
    assert_eq!(view["dnsIp"], DNS_IP.to_string());
    let server_public = decode_key(view["serverPublicKey"].as_str().expect("server key"));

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
    let client_private = decode_key(created["privateKey"].as_str().expect("private key"));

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
    assert_eq!(answer_ip(&reply), std::net::Ipv4Addr::UNSPECIFIED);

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
    assert_eq!(answer_ip(&reply), std::net::Ipv4Addr::UNSPECIFIED);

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
