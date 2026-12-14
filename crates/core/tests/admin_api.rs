//! Phase 3 end to end: the admin REST API drives real filtering, client list
//! assignment and the query log through the running server.

mod common;

use std::net::{Ipv4Addr, SocketAddr};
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
        std::env::temp_dir().join(format!("ferrous-admin-{tag}-{}.{ext}", std::process::id()));
    let _ = std::fs::remove_file(&path);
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

async fn wait_for_api(client: &reqwest::Client, base: &str) -> Value {
    for _ in 0..60 {
        if let Ok(response) = client.get(format!("{base}/api/status")).send().await
            && response.status().is_success()
        {
            return response.json().await.expect("status json");
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("admin API never became ready");
}

async fn dns_query(client: &UdpSocket, listen: SocketAddr, id: u16, name: &str) -> Message {
    let payload = common::query_bytes(id, name, RecordType::A);
    common::ask(client, &payload, listen, id).await
}

fn answer(message: &Message) -> Option<Ipv4Addr> {
    match message.answers.first().map(|record| &record.data) {
        Some(RData::A(A(ip))) => Some(*ip),
        _ => None,
    }
}

async fn assert_blocked(client: &UdpSocket, listen: SocketAddr, id: u16, name: &str) {
    let message = dns_query(client, listen, id, name).await;
    assert_eq!(message.metadata.response_code, ResponseCode::NoError);
    assert_eq!(
        answer(&message),
        Some(Ipv4Addr::UNSPECIFIED),
        "{name} should be blocked"
    );
}

async fn assert_forwarded(client: &UdpSocket, listen: SocketAddr, id: u16, name: &str) {
    let message = dns_query(client, listen, id, name).await;
    assert_eq!(
        answer(&message),
        Some(common::UPSTREAM_A),
        "{name} should reach the upstream"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn api_drives_lists_clients_and_query_log() {
    let db = temp_path("state", "db");
    let qlog = temp_path("queries", "db");
    let api_addr = common::free_tcp_port();
    let ads_list = write_list("ads", "ads.example.com\n");
    let trk_list = write_list("trk", "tracker.example.com\n");
    let ads_url = ads_list.clone();
    let trk_url = trk_list.clone();

    let (upstream, _hits) = common::spawn_counting_sink_upstream();
    let (listen, _shutdown) = common::start_server(upstream, |config| {
        config.state_db = Some(db.clone());
        config.query_log = Some(qlog.clone());
        config.api_listen = Some(api_addr);
        config.lists = vec![
            ListSource {
                url: ads_list,
                interval_hours: 24,
                format: "plain".to_string(),
                category: "ads".to_string(),
                action: "block".to_string(),
            },
            ListSource {
                url: trk_list,
                interval_hours: 24,
                format: "plain".to_string(),
                category: "ads".to_string(),
                action: "block".to_string(),
            },
        ];
    })
    .await;

    let http = reqwest::Client::new();
    let base = format!("http://{api_addr}");
    let status = wait_for_api(&http, &base).await;
    assert_eq!(status["listCount"], 2, "config lists seeded the store");

    let lists = json_of(
        http.get(format!("{base}/api/lists"))
            .send()
            .await
            .expect("lists"),
    )
    .await;
    let lists = lists.as_array().expect("lists array");
    assert_eq!(lists.len(), 2);
    let id_of = |url: &str| {
        lists
            .iter()
            .find(|list| list["url"].as_str() == Some(url))
            .unwrap_or_else(|| panic!("list {url} missing"))["id"]
            .as_i64()
            .expect("id")
    };
    let ads_id = id_of(&ads_url);
    let trk_id = id_of(&trk_url);
    assert_ne!(ads_id, trk_id);

    // Configure an existing client that owns only the ads list.
    let created = json_of(
        http.post(format!("{base}/api/clients"))
            .json(&json!({"name": "Kid", "ip": "127.0.0.1", "listIds": [ads_id]}))
            .send()
            .await
            .expect("create client"),
    )
    .await;
    let client_id = created["id"].as_i64().expect("client id");
    assert_eq!(created["listIds"], json!([ads_id]));

    let dns = UdpSocket::bind("127.0.0.1:0").await.expect("dns client");
    assert_blocked(&dns, listen, 1, "ads.example.com.").await;
    assert_forwarded(&dns, listen, 2, "tracker.example.com.").await;

    // Reassign the client to the tracker list: the verdicts flip.
    let patched = json_of(
        http.patch(format!("{base}/api/clients/{client_id}"))
            .json(&json!({"listIds": [trk_id]}))
            .send()
            .await
            .expect("patch client"),
    )
    .await;
    assert_eq!(patched["listIds"], json!([trk_id]));
    assert_forwarded(&dns, listen, 3, "ads.example.com.").await;
    assert_blocked(&dns, listen, 4, "tracker.example.com.").await;

    // Query log and stats reflect the live traffic; the writer flushes on idle.
    let mut page = json!({"total": 0});
    for _ in 0..60 {
        page = json_of(
            http.get(format!("{base}/api/querylog?limit=50"))
                .send()
                .await
                .expect("querylog"),
        )
        .await;
        if page["total"].as_u64().unwrap_or(0) >= 4 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(page["total"].as_u64().unwrap_or(0) >= 4, "log rows: {page}");
    let entries = page["entries"].as_array().expect("entries");
    assert!(
        entries
            .iter()
            .any(|entry| entry["name"] == "tracker.example.com" && entry["blocked"] == true),
        "blocked query must be logged"
    );

    let blocked_only = json_of(
        http.get(format!("{base}/api/querylog?blocked=true&client=127.0.0.1"))
            .send()
            .await
            .expect("filtered log"),
    )
    .await;
    assert!(
        blocked_only["entries"]
            .as_array()
            .expect("entries")
            .iter()
            .all(|entry| entry["blocked"] == true)
    );

    let stats = json_of(
        http.get(format!("{base}/api/stats?days=7"))
            .send()
            .await
            .expect("stats"),
    )
    .await;
    let total: u64 = stats["days"]
        .as_array()
        .expect("days")
        .iter()
        .map(|day| day["total"].as_u64().unwrap_or(0))
        .sum();
    assert!(total >= 4, "stats totals: {stats}");
    assert!(
        stats["topBlocked"]
            .as_array()
            .expect("topBlocked")
            .iter()
            .any(|item| item["key"] == "tracker.example.com")
    );

    // Invalid inputs are rejected with real status codes.
    let bad_ip = http
        .post(format!("{base}/api/clients"))
        .json(&json!({"name": "Bad", "ip": "not-an-ip", "listIds": []}))
        .send()
        .await
        .expect("bad client");
    assert_eq!(bad_ip.status(), 400);
    let missing = http
        .patch(format!("{base}/api/lists/99999"))
        .json(&json!({"enabled": false}))
        .send()
        .await
        .expect("missing list");
    assert_eq!(missing.status(), 404);

    // Deleting the client puts 127.0.0.1 back on all lists.
    let deleted = http
        .delete(format!("{base}/api/clients/{client_id}"))
        .send()
        .await
        .expect("delete client");
    assert!(deleted.status().is_success());
    assert_blocked(&dns, listen, 5, "tracker.example.com.").await;

    // Deleting a list removes it from filtering.
    let deleted_list = http
        .delete(format!("{base}/api/lists/{trk_id}"))
        .send()
        .await
        .expect("delete list");
    assert!(deleted_list.status().is_success());
    assert_forwarded(&dns, listen, 6, "tracker.example.com.").await;

    let _ = std::fs::remove_file(&db);
    let _ = std::fs::remove_file(&qlog);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn api_requires_the_bearer_token() {
    let db = temp_path("auth-state", "db");
    let api_addr = common::free_tcp_port();
    let (upstream, _hits) = common::spawn_counting_sink_upstream();
    let (_listen, _shutdown) = common::start_server(upstream, |config| {
        config.state_db = Some(db.clone());
        config.api_listen = Some(api_addr);
        config.api_token = Some("test-token".to_string());
    })
    .await;

    let http = reqwest::Client::new();
    let base = format!("http://{api_addr}");

    for _ in 0..60 {
        if let Ok(response) = http.get(format!("{base}/api/status")).send().await {
            assert_eq!(response.status(), 401, "missing token must be rejected");
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let wrong = http
        .get(format!("{base}/api/status"))
        .bearer_auth("wrong-token")
        .send()
        .await
        .expect("wrong token");
    assert_eq!(wrong.status(), 401);

    let ok = http
        .get(format!("{base}/api/status"))
        .bearer_auth("test-token")
        .send()
        .await
        .expect("good token");
    assert_eq!(ok.status(), 200);
    assert!(ok.json::<Value>().await.expect("json")["version"].is_string());

    let _ = std::fs::remove_file(&db);
}
