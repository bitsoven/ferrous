//! WireGuard configured entirely from the UI/API: no `[wireguard]` in config,
//! settings created through `PUT /api/wireguard/settings`, then a client joins,
//! the endpoint is disabled/enabled and the server key rotated.

mod common;
mod wg_common;

use std::path::PathBuf;
use std::time::Duration;

use boringtun::noise::Tunn;
use boringtun::x25519::{PublicKey, StaticSecret};
use ferrous_core::config::ListSource;
use serde_json::{Value, json};
use tokio::net::UdpSocket;
use wg_common::{CLIENT_IP, DNS_IP, answer_ip, decode_key, dns_query_packet, handshake, try_query};

fn temp_path(tag: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!("ferrous-wgset-{tag}-{}.db", std::process::id()));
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
async fn ui_only_setup_enable_disable_and_rotate() {
    let db = temp_path("state");
    let api_addr = common::free_tcp_port();
    let wg_addr = common::free_port();
    let ads_list = {
        let path =
            std::env::temp_dir().join(format!("ferrous-wgset-ads-{}.txt", std::process::id()));
        std::fs::write(&path, "ads.example.com\n").expect("write list");
        path.to_string_lossy().into_owned()
    };

    let (upstream, _) = common::spawn_counting_sink_upstream();
    let (listen, _shutdown) = common::start_server(upstream, |config| {
        config.state_db = Some(db.clone());
        config.api_listen = Some(api_addr);
        // No [wireguard] at all: everything must be created through the API.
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
        .expect("view")
        .json()
        .await
        .expect("json");
    assert_eq!(view["configured"], false);
    assert_eq!(view["enabled"], false);

    // First save generates the server key pair.
    let configured: Value = http
        .put(format!("{base}/api/wireguard/settings"))
        .json(&json!({
            "enabled": true,
            "listen": wg_addr.to_string(),
            "dnsIp": DNS_IP.to_string()
        }))
        .send()
        .await
        .expect("configure")
        .json()
        .await
        .expect("json");
    assert_eq!(configured["configured"], true);
    assert_eq!(configured["enabled"], true);
    assert_eq!(configured["listen"], wg_addr.to_string());
    let server_public = decode_key(configured["serverPublicKey"].as_str().expect("server key"));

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
    .expect("tunnel answer after UI setup");
    assert_eq!(answer_ip(&reply), std::net::Ipv4Addr::UNSPECIFIED);

    // Disable: the endpoint stops answering even for an established session.
    let disabled: Value = http
        .put(format!("{base}/api/wireguard/settings"))
        .json(&json!({"enabled": false}))
        .send()
        .await
        .expect("disable")
        .json()
        .await
        .expect("json");
    assert_eq!(disabled["enabled"], false);
    assert_eq!(disabled["configured"], true);
    let silent = try_query(
        &mut client,
        &mut tun,
        wg_addr,
        &dns_query_packet(2, "ads.example.com."),
        Duration::from_millis(800),
    )
    .await;
    assert!(silent.is_none(), "disabled endpoint must be silent");

    // Re-enable on the same address: the client re-handshakes and works again.
    let reenabled: Value = http
        .put(format!("{base}/api/wireguard/settings"))
        .json(&json!({"enabled": true}))
        .send()
        .await
        .expect("re-enable")
        .json()
        .await
        .expect("json");
    assert_eq!(reenabled["enabled"], true);
    handshake(&mut client, &mut tun, wg_addr).await;
    let reply = try_query(
        &mut client,
        &mut tun,
        wg_addr,
        &dns_query_packet(3, "ads.example.com."),
        Duration::from_secs(3),
    )
    .await
    .expect("re-enabled endpoint answers");
    assert_eq!(answer_ip(&reply), std::net::Ipv4Addr::UNSPECIFIED);

    // Rotating the server key invalidates the old public key.
    let rotated: Value = http
        .put(format!("{base}/api/wireguard/settings"))
        .json(&json!({"enabled": true, "rotateServerKey": true}))
        .send()
        .await
        .expect("rotate")
        .json()
        .await
        .expect("json");
    assert_ne!(rotated["serverPublicKey"], configured["serverPublicKey"]);
    let new_server_public = decode_key(rotated["serverPublicKey"].as_str().expect("new key"));

    let mut new_tun = Tunn::new(
        StaticSecret::from(client_private),
        PublicKey::from(new_server_public),
        None,
        Some(25),
        2,
        None,
    );
    handshake(&mut client, &mut new_tun, wg_addr).await;
    let reply = try_query(
        &mut client,
        &mut new_tun,
        wg_addr,
        &dns_query_packet(4, "ads.example.com."),
        Duration::from_secs(3),
    )
    .await
    .expect("new server key works with the same peer");
    assert_eq!(answer_ip(&reply), std::net::Ipv4Addr::UNSPECIFIED);

    // Validation: an invalid listen address is rejected and nothing changes.
    let bad = http
        .put(format!("{base}/api/wireguard/settings"))
        .json(&json!({"enabled": true, "listen": "not-an-address"}))
        .send()
        .await
        .expect("bad listen");
    assert_eq!(bad.status(), 400);
    let after: Value = http
        .get(format!("{base}/api/wireguard"))
        .send()
        .await
        .expect("view")
        .json()
        .await
        .expect("json");
    assert_eq!(after["listen"], wg_addr.to_string());

    let _ = listen;
    let _ = std::fs::remove_file(&db);
}
