//! End to end: custom rules through the admin API drive live DNS decisions and
//! the query log, and survive a restart.

mod common;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use ferrous_core::config::ListSource;
use hickory_proto::op::{Message, ResponseCode};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{RData, RecordType};
use serde_json::{Value, json};
use tokio::net::UdpSocket;

fn temp_path(tag: &str, ext: &str) -> PathBuf {
    let path =
        std::env::temp_dir().join(format!("ferrous-rules-{tag}-{}.{ext}", std::process::id()));
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
    }
    path
}

fn write_list(tag: &str, content: &str) -> String {
    let path = temp_path(tag, "txt");
    std::fs::write(&path, content).expect("write list");
    path.to_string_lossy().into_owned()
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

async fn query(
    client: &UdpSocket,
    listen: SocketAddr,
    id: u16,
    name: &str,
    qtype: RecordType,
) -> Message {
    let payload = common::query_bytes(id, name, qtype);
    common::ask(client, &payload, listen, id).await
}

fn first_answer(message: &Message) -> Option<&RData> {
    message.answers.first().map(|record| &record.data)
}

async fn assert_blocked(client: &UdpSocket, listen: SocketAddr, id: u16, name: &str) {
    let message = query(client, listen, id, name, RecordType::A).await;
    assert_eq!(message.metadata.response_code, ResponseCode::NoError);
    assert_eq!(
        first_answer(&message),
        Some(&RData::A(A(std::net::Ipv4Addr::UNSPECIFIED))),
        "{name} should be blocked"
    );
}

async fn assert_forwarded(client: &UdpSocket, listen: SocketAddr, id: u16, name: &str) {
    let message = query(client, listen, id, name, RecordType::A).await;
    assert_eq!(
        first_answer(&message),
        Some(&RData::A(A(common::UPSTREAM_A))),
        "{name} should be forwarded"
    );
}

async fn add_rule(http: &reqwest::Client, base: &str, body: Value) -> Value {
    json_of(
        http.post(format!("{base}/api/rules"))
            .json(&body)
            .send()
            .await
            .expect("post rule"),
    )
    .await
}

async fn wait_for_entry(http: &reqwest::Client, base: &str, name: &str, reason: &str) -> Value {
    for _ in 0..80 {
        if let Ok(response) = http
            .get(format!("{base}/api/querylog?limit=200"))
            .send()
            .await
            && response.status().is_success()
        {
            let page: Value = response.json().await.expect("query log json");
            if let Some(entry) = page["entries"].as_array().and_then(|entries| {
                entries
                    .iter()
                    .find(|entry| entry["name"] == name && entry["reason"] == reason)
            }) {
                return entry.clone();
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("query log never recorded {name} with reason {reason}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn custom_rules_drive_dns_precedence_and_query_log() {
    let db = temp_path("state", "db");
    let qlog = temp_path("log", "db");
    let api_addr = common::free_tcp_port();
    let list = write_list("ads", "listed.example\n");
    let (upstream, _hits) = common::spawn_counting_sink_upstream();
    let (listen, _shutdown) = common::start_server(upstream, |config| {
        config.state_db = Some(db.clone());
        config.query_log = Some(qlog.clone());
        config.api_listen = Some(api_addr);
        config.lists = vec![ListSource {
            url: list,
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
    let dns = UdpSocket::bind("127.0.0.1:0").await.expect("dns client");

    assert_blocked(&dns, listen, 1, "listed.example.").await;

    // Custom block rule, logged as category "custom" with reason "rule:custom".
    let block = add_rule(&http, &base, json!({ "text": "||custom.example^" })).await;
    assert_eq!(block["kind"], "block");
    assert_eq!(block["enabled"], true);
    assert_blocked(&dns, listen, 2, "custom.example.").await;
    assert_blocked(&dns, listen, 3, "sub.custom.example.").await;
    let entry = wait_for_entry(&http, &base, "custom.example", "rule:custom").await;
    assert_eq!(entry["category"], "custom");
    assert_eq!(entry["blocked"], true);

    // Allow rules bypass both custom blocks and list blocks.
    add_rule(&http, &base, json!({ "text": "@@||custom.example^" })).await;
    add_rule(&http, &base, json!({ "text": "@@||listed.example^" })).await;
    assert_forwarded(&dns, listen, 4, "custom.example.").await;
    assert_forwarded(&dns, listen, 5, "listed.example.").await;

    // $important block beats the allow rule.
    add_rule(
        &http,
        &base,
        json!({ "text": "||important.example^$important" }),
    )
    .await;
    add_rule(&http, &base, json!({ "text": "@@||important.example^" })).await;
    assert_blocked(&dns, listen, 6, "important.example.").await;

    // $dnstype matches only listed query types.
    add_rule(
        &http,
        &base,
        json!({ "text": "||typed.example^$dnstype=AAAA" }),
    )
    .await;
    assert_forwarded(&dns, listen, 7, "typed.example.").await;
    let aaaa = query(&dns, listen, 8, "typed.example.", RecordType::AAAA).await;
    assert_eq!(
        first_answer(&aaaa),
        Some(&RData::AAAA(hickory_proto::rr::rdata::AAAA(
            "::".parse().expect("v6")
        )))
    );

    // $client restricts by source IP/CIDR; PATCH swaps the range and applies live.
    add_rule(
        &http,
        &base,
        json!({ "text": "||client.example^$client=192.0.2.1" }),
    )
    .await;
    assert_forwarded(&dns, listen, 9, "client.example.").await;
    let client_rule = json_of(
        http.post(format!("{base}/api/rules"))
            .json(&json!({ "text": "||client2.example^$client=192.0.2.0/24" }))
            .send()
            .await
            .expect("post client rule"),
    )
    .await;
    let client_id = client_rule["id"].as_i64().expect("id");
    assert_forwarded(&dns, listen, 10, "client2.example.").await;
    let patched = json_of(
        http.patch(format!("{base}/api/rules/{client_id}"))
            .json(&json!({ "text": "||client2.example^$client=127.0.0.0/8" }))
            .send()
            .await
            .expect("patch client rule"),
    )
    .await;
    assert_eq!(patched["text"], "||client2.example^$client=127.0.0.0/8");
    assert_blocked(&dns, listen, 11, "client2.example.").await;

    // $denyallow exempts the listed domains from that block rule only.
    add_rule(
        &http,
        &base,
        json!({ "text": "||deny.example^$denyallow=ok.deny.example" }),
    )
    .await;
    assert_blocked(&dns, listen, 12, "deny.example.").await;
    assert_forwarded(&dns, listen, 13, "ok.deny.example.").await;

    // $badfilter cancels the matching rule.
    add_rule(&http, &base, json!({ "text": "||cancel.example^" })).await;
    assert_blocked(&dns, listen, 14, "cancel.example.").await;
    add_rule(
        &http,
        &base,
        json!({ "text": "||cancel.example^$badfilter" }),
    )
    .await;
    assert_forwarded(&dns, listen, 15, "cancel.example.").await;

    // Deleting a rule takes effect immediately.
    let deny_id = json_of(
        http.get(format!("{base}/api/rules"))
            .send()
            .await
            .expect("rules"),
    )
    .await
    .as_array()
    .expect("rules")
    .iter()
    .find(|rule| rule["text"] == "||deny.example^$denyallow=ok.deny.example")
    .expect("deny rule")["id"]
        .as_i64()
        .expect("id");
    let deleted = http
        .delete(format!("{base}/api/rules/{deny_id}"))
        .send()
        .await
        .expect("delete rule");
    assert!(deleted.status().is_success());
    assert_forwarded(&dns, listen, 16, "deny.example.").await;

    // Invalid, duplicate and unknown-id operations are rejected.
    let invalid = http
        .post(format!("{base}/api/rules"))
        .json(&json!({ "text": "||x.example^$bogus" }))
        .send()
        .await
        .expect("invalid rule");
    assert_eq!(invalid.status(), 400);
    let duplicate = http
        .post(format!("{base}/api/rules"))
        .json(&json!({ "text": "||custom.example^" }))
        .send()
        .await
        .expect("duplicate rule");
    assert_eq!(duplicate.status(), 409);
    let missing = http
        .patch(format!("{base}/api/rules/99999"))
        .json(&json!({ "enabled": false }))
        .send()
        .await
        .expect("missing rule");
    assert_eq!(missing.status(), 404);
    let missing_delete = http
        .delete(format!("{base}/api/rules/99999"))
        .send()
        .await
        .expect("missing delete");
    assert_eq!(missing_delete.status(), 404);

    // The curated presets catalog is served by the real backend.
    let presets = json_of(
        http.get(format!("{base}/api/presets"))
            .send()
            .await
            .expect("presets"),
    )
    .await;
    let presets = presets.as_array().expect("presets array");
    assert!(presets.len() >= 12);
    assert!(presets.iter().all(|preset| {
        preset["url"]
            .as_str()
            .is_some_and(|url| url.starts_with("https://"))
    }));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn custom_rules_survive_a_restart() {
    let db = temp_path("restart", "db");
    let api_addr = common::free_tcp_port();
    let upstream = common::spawn_sink_upstream();
    {
        let (listen, shutdown) = common::start_server(upstream, |config| {
            config.state_db = Some(db.clone());
            config.api_listen = Some(api_addr);
        })
        .await;
        let http = reqwest::Client::new();
        let base = format!("http://{api_addr}");
        wait_for_api(&http, &base).await;
        add_rule(&http, &base, json!({ "text": "||persist.example^" })).await;
        let dns = UdpSocket::bind("127.0.0.1:0").await.expect("dns client");
        assert_blocked(&dns, listen, 1, "persist.example.").await;
        let _ = shutdown.send(());
        tokio::time::sleep(Duration::from_millis(250)).await;
    }

    let api_addr = common::free_tcp_port();
    let (listen, _shutdown) = common::start_server(upstream, |config| {
        config.state_db = Some(db.clone());
        config.api_listen = Some(api_addr);
    })
    .await;
    let dns = UdpSocket::bind("127.0.0.1:0").await.expect("dns client");
    assert_blocked(&dns, listen, 2, "persist.example.").await;

    let http = reqwest::Client::new();
    let base = format!("http://{api_addr}");
    wait_for_api(&http, &base).await;
    let rules = json_of(
        http.get(format!("{base}/api/rules"))
            .send()
            .await
            .expect("rules"),
    )
    .await;
    assert_eq!(rules[0]["text"], "||persist.example^");
}
