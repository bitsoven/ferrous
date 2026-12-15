//! End to end: blocked services, schedules, client overrides, allowlist and
//! pause precedence through the running server and admin API.

mod common;

use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;

use chrono::{Datelike, Local};
use hickory_proto::op::{Message, ResponseCode};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{RData, RecordType};
use serde_json::{Value, json};
use tokio::net::UdpSocket;

fn temp_path(tag: &str, ext: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "ferrous-services-{tag}-{}.{ext}",
        std::process::id()
    ));
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
    }
    path
}

async fn json_of(response: reqwest::Response) -> Value {
    let status = response.status();
    let text = response.text().await.expect("body");
    assert!(status.is_success(), "unexpected HTTP {status}: {text}");
    serde_json::from_str(&text).unwrap_or_else(|_| panic!("not json: {text}"))
}

async fn wait_for_api(client: &reqwest::Client, base: &str) {
    for _ in 0..60 {
        if let Ok(response) = client.get(format!("{base}/api/status")).send().await
            && response.status().is_success()
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("admin API never became ready");
}

fn answer(message: &Message) -> Option<Ipv4Addr> {
    match message.answers.first().map(|record| &record.data) {
        Some(RData::A(A(ip))) => Some(*ip),
        _ => None,
    }
}

async fn query(client: &UdpSocket, listen: SocketAddr, id: u16, name: &str) -> Message {
    let payload = common::query_bytes(id, name, RecordType::A);
    common::ask(client, &payload, listen, id).await
}

async fn assert_blocked(client: &UdpSocket, listen: SocketAddr, id: u16, name: &str) {
    let message = query(client, listen, id, name).await;
    assert_eq!(message.metadata.response_code, ResponseCode::NoError);
    assert_eq!(
        answer(&message),
        Some(Ipv4Addr::UNSPECIFIED),
        "{name} should be blocked"
    );
}

async fn assert_forwarded(client: &UdpSocket, listen: SocketAddr, id: u16, name: &str) {
    let message = query(client, listen, id, name).await;
    assert_eq!(
        answer(&message),
        Some(common::UPSTREAM_A),
        "{name} should be forwarded"
    );
}

async fn set_services(http: &reqwest::Client, base: &str, enabled: Value) -> Value {
    json_of(
        http.put(format!("{base}/api/services"))
            .json(&json!({ "enabled": enabled }))
            .send()
            .await
            .expect("put services"),
    )
    .await
}

async fn wait_for_entry(http: &reqwest::Client, base: &str, name: &str, blocked: bool) -> Value {
    for _ in 0..80 {
        if let Ok(response) = http
            .get(format!("{base}/api/querylog?limit=200"))
            .send()
            .await
            && response.status().is_success()
        {
            let page: Value = response.json().await.expect("query log json");
            if let Some(entry) = page["entries"]
                .as_array()
                .and_then(|entries| {
                    entries
                        .iter()
                        .find(|entry| entry["name"] == name && entry["blocked"] == blocked)
                })
                .cloned()
            {
                return entry;
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("query log never recorded {name} blocked={blocked}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn blocked_services_drive_dns_and_query_log() {
    let db = temp_path("state", "db");
    let qlog = temp_path("log", "db");
    let api_addr = common::free_tcp_port();
    let (upstream, _hits) = common::spawn_counting_sink_upstream();
    let (listen, _shutdown) = common::start_server(upstream, |config| {
        config.state_db = Some(db.clone());
        config.query_log = Some(qlog.clone());
        config.api_listen = Some(api_addr);
        config.allowlist = vec!["allowed.tiktok.com".to_string()];
    })
    .await;

    let http = reqwest::Client::new();
    let base = format!("http://{api_addr}");
    wait_for_api(&http, &base).await;
    let dns = UdpSocket::bind("127.0.0.1:0").await.expect("dns client");

    // Catalog is served and starts disabled: nothing is blocked yet.
    let catalog = json_of(
        http.get(format!("{base}/api/services"))
            .send()
            .await
            .expect("services"),
    )
    .await;
    let tiktok = catalog
        .as_array()
        .expect("catalog")
        .iter()
        .find(|service| service["id"] == "tiktok")
        .expect("tiktok present")
        .clone();
    assert_eq!(tiktok["enabled"], false);
    assert_eq!(tiktok["schedule"], Value::Null);
    assert_forwarded(&dns, listen, 1, "tiktok.com.").await;

    // Enable globally: service domains block, others forward, allowlist wins.
    let updated = set_services(
        &http,
        &base,
        json!([
            { "id": "tiktok", "schedule": null },
            { "id": "discord", "schedule": null }
        ]),
    )
    .await;
    let view = updated
        .as_array()
        .expect("updated")
        .iter()
        .find(|service| service["id"] == "tiktok")
        .expect("tiktok")
        .clone();
    assert_eq!(view["enabled"], true);
    assert_eq!(view["schedule"], Value::Null);

    assert_blocked(&dns, listen, 2, "tiktok.com.").await;
    assert_blocked(&dns, listen, 3, "www.tiktok.com.").await;
    assert_forwarded(&dns, listen, 4, "example.com.").await;
    assert_forwarded(&dns, listen, 5, "allowed.tiktok.com.").await;

    let entry = wait_for_entry(&http, &base, "tiktok.com", true).await;
    assert_eq!(entry["reason"], "service:tiktok");
    assert_eq!(entry["category"], "service");

    // Client override: only its custom always-on set applies for that client.
    let client = json_of(
        http.post(format!("{base}/api/clients"))
            .json(&json!({ "name": "Kid", "ip": "127.0.0.1", "listIds": [] }))
            .send()
            .await
            .expect("create client"),
    )
    .await;
    let client_id = client["id"].as_i64().expect("client id");
    assert_eq!(client["servicesOverride"], false);
    assert_eq!(client["serviceIds"], json!([]));

    let overridden = json_of(
        http.put(format!("{base}/api/clients/{client_id}/services"))
            .json(&json!({ "override": true, "serviceIds": ["discord"] }))
            .send()
            .await
            .expect("client services"),
    )
    .await;
    assert_eq!(overridden["servicesOverride"], true);
    assert_eq!(overridden["serviceIds"], json!(["discord"]));

    let listed = json_of(
        http.get(format!("{base}/api/clients"))
            .send()
            .await
            .expect("clients"),
    )
    .await;
    assert_eq!(listed[0]["servicesOverride"], true);
    assert_eq!(listed[0]["serviceIds"], json!(["discord"]));

    assert_forwarded(&dns, listen, 6, "tiktok.com.").await;
    assert_blocked(&dns, listen, 7, "discord.com.").await;
    let entry = wait_for_entry(&http, &base, "discord.com", true).await;
    assert_eq!(entry["reason"], "service:discord");
    assert_eq!(entry["category"], "service");

    // Turning the override off restores the global set for the client.
    json_of(
        http.put(format!("{base}/api/clients/{client_id}/services"))
            .json(&json!({ "override": false, "serviceIds": [] }))
            .send()
            .await
            .expect("clear override"),
    )
    .await;
    assert_blocked(&dns, listen, 8, "tiktok.com.").await;

    // An inactive schedule allows the service.
    let today = 1u8 << Local::now().weekday().num_days_from_monday();
    let tomorrow = 1u8 << ((Local::now().weekday().num_days_from_monday() + 1) % 7);
    set_services(
        &http,
        &base,
        json!([{
            "id": "youtube",
            "schedule": { "daysMask": tomorrow, "startMinute": 0, "endMinute": 1440 }
        }]),
    )
    .await;
    assert_forwarded(&dns, listen, 9, "youtube.com.").await;

    // An active schedule (today only) blocks it again.
    set_services(
        &http,
        &base,
        json!([{
            "id": "youtube",
            "schedule": { "daysMask": today, "startMinute": 0, "endMinute": 1440 }
        }]),
    )
    .await;
    assert_blocked(&dns, listen, 10, "youtube.com.").await;

    // Per-client pause still wins over service blocks.
    let paused = json_of(
        http.patch(format!("{base}/api/clients/{client_id}"))
            .json(&json!({ "paused": true }))
            .send()
            .await
            .expect("pause"),
    )
    .await;
    assert_eq!(paused["paused"], true);
    assert_blocked(&dns, listen, 11, "youtube.com.").await;
    let entry = wait_for_entry(&http, &base, "youtube.com", true).await;
    assert!(
        entry["reason"] == "paused" || entry["reason"] == "service:youtube",
        "paused client query logged: {entry}"
    );

    // Disabling the client removes its override; global services apply again.
    json_of(
        http.patch(format!("{base}/api/clients/{client_id}"))
            .json(&json!({ "paused": false, "enabled": false }))
            .send()
            .await
            .expect("disable"),
    )
    .await;
    assert_blocked(&dns, listen, 12, "youtube.com.").await;

    // Invalid input is rejected without changing the stored set.
    let bad = http
        .put(format!("{base}/api/services"))
        .json(&json!({ "enabled": [{ "id": "not-a-service", "schedule": null }] }))
        .send()
        .await
        .expect("bad services");
    assert_eq!(bad.status(), 400);
    let bad_client = http
        .put(format!("{base}/api/clients/{client_id}/services"))
        .json(&json!({ "override": true, "serviceIds": ["nope"] }))
        .send()
        .await
        .expect("bad client services");
    assert_eq!(bad_client.status(), 400);
    assert_blocked(&dns, listen, 13, "youtube.com.").await;

    // Deleting the client and disabling all services allows again.
    let deleted = http
        .delete(format!("{base}/api/clients/{client_id}"))
        .send()
        .await
        .expect("delete client");
    assert!(deleted.status().is_success());
    set_services(&http, &base, json!([])).await;
    assert_forwarded(&dns, listen, 14, "youtube.com.").await;
}
