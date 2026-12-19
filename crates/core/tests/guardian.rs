//! Phase 4 end to end: quota enforcement from clustered query history, time
//! requests, pauses, and attempt alerts delivered to a real HTTP receiver.

mod common;

use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;

use ferrous_core::config::ListSource;
use hickory_proto::op::Message;
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{RData, RecordType};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

fn temp_path(tag: &str, ext: &str) -> PathBuf {
    let path =
        std::env::temp_dir().join(format!("ferrous-guard-{tag}-{}.{ext}", std::process::id()));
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
    assert!(status.is_success(), "HTTP {status}: {text}");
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

async fn query(client: &UdpSocket, listen: SocketAddr, id: u16, name: &str) -> Message {
    let payload = common::query_bytes(id, name, RecordType::A);
    common::ask(client, &payload, listen, id).await
}

fn answer_ip(message: &Message) -> Option<Ipv4Addr> {
    match message.answers.first().map(|record| &record.data) {
        Some(RData::A(A(ip))) => Some(*ip),
        _ => None,
    }
}

async fn assert_blocked(client: &UdpSocket, listen: SocketAddr, id: u16, name: &str) {
    assert_eq!(
        answer_ip(&query(client, listen, id, name).await),
        Some(Ipv4Addr::UNSPECIFIED),
        "{name} should be blocked"
    );
}

async fn assert_forwarded(client: &UdpSocket, listen: SocketAddr, id: u16, name: &str) {
    assert_eq!(
        answer_ip(&query(client, listen, id, name).await),
        Some(common::UPSTREAM_A),
        "{name} should be forwarded"
    );
}

/// Inserts usage rows for today directly into the live query log (the running
/// server only appends; this stands in for earlier browsing).
fn seed_usage(path: &PathBuf, client: &str, category: &str, offsets_secs: &[i64]) {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs() as i64;
    let mut attempts = 0;
    loop {
        let conn = rusqlite::Connection::open(path).expect("open log");
        let result = (|| -> rusqlite::Result<()> {
            let tx = conn.unchecked_transaction()?;
            {
                let mut stmt = tx.prepare(
                    "INSERT INTO queries(ts, client, name, qtype, rcode, blocked, latency_us, category, reason)
                     VALUES (?1, ?2, ?3, 1, 0, 0, 1000, ?4, NULL)",
                )?;
                for offset in offsets_secs {
                    stmt.execute(rusqlite::params![
                        now - offset,
                        client,
                        "feed.social.example",
                        category
                    ])?;
                }
            }
            tx.commit()
        })();
        match result {
            Ok(()) => return,
            Err(err) if attempts < 20 => {
                attempts += 1;
                let _ = err;
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(err) => panic!("could not seed usage: {err}"),
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn quota_blocks_after_usage_then_grants_and_logs_the_reason() {
    let db = temp_path("quota-state", "db");
    let qlog = temp_path("quota-log", "db");
    let api_addr = common::free_tcp_port();
    let social_list = write_list("social", "social.example\n");

    let (upstream, _hits) = common::spawn_counting_sink_upstream();
    let (listen, _shutdown) = common::start_server(upstream, |config| {
        config.state_db = Some(db.clone());
        config.query_log = Some(qlog.clone());
        config.api_listen = Some(api_addr);
        config.lists = vec![ListSource {
            url: social_list,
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

    // Seeded config list defaults to ads/block; switch it to a social tracker.
    let lists = json_of(
        http.get(format!("{base}/api/lists"))
            .send()
            .await
            .expect("lists"),
    )
    .await;
    let list_id = lists[0]["id"].as_i64().expect("list id");
    let patched = json_of(
        http.patch(format!("{base}/api/lists/{list_id}"))
            .json(&json!({"category": "social", "action": "track"}))
            .send()
            .await
            .expect("patch list"),
    )
    .await;
    assert_eq!(patched["category"], "social");
    assert_eq!(patched["action"], "track");

    let client = json_of(
        http.post(format!("{base}/api/clients"))
            .json(&json!({"name": "Kid", "ip": "127.0.0.1", "listIds": [list_id]}))
            .send()
            .await
            .expect("client"),
    )
    .await;
    let client_id = client["id"].as_i64().expect("client id");
    let quota = json_of(
        http.post(format!("{base}/api/clients/{client_id}/quotas"))
            .json(&json!({"category": "social", "minutes": 2, "daysMask": 127}))
            .send()
            .await
            .expect("quota"),
    )
    .await;
    assert_eq!(quota["minutes"], 2);

    let dns = UdpSocket::bind("127.0.0.1:0").await.expect("dns client");

    // First query is allowed (under quota) and cached like any forwarded name.
    assert_forwarded(&dns, listen, 1, "social.example.").await;

    // Three minutes of earlier usage (queries 30 s apart) exceed the 2-minute
    // budget; the next query must be blocked even though the name is cached.
    seed_usage(&qlog, "127.0.0.1", "social", &[180, 150, 120, 90, 60]);
    assert_blocked(&dns, listen, 2, "social.example.").await;

    // The block is attributed to the quota in the query log.
    let mut log = json!({"entries": []});
    for _ in 0..60 {
        log = json_of(
            http.get(format!("{base}/api/querylog?limit=20"))
                .send()
                .await
                .expect("log"),
        )
        .await;
        let found = log["entries"]
            .as_array()
            .expect("entries")
            .iter()
            .any(|entry| entry["reason"] == "quota:social" && entry["blocked"] == true);
        if found {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        log["entries"]
            .as_array()
            .expect("entries")
            .iter()
            .any(|entry| entry["reason"] == "quota:social"
                && entry["category"] == "social"
                && entry["blocked"] == true),
        "quota block must be logged with reason and category: {log}"
    );

    // The device asks for more time without an admin token; the peer IP
    // identifies the client.
    let request = json_of(
        http.post(format!("{base}/api/time-requests"))
            .json(&json!({"category": "social", "minutes": 30}))
            .send()
            .await
            .expect("time request"),
    )
    .await;
    assert_eq!(request["status"], "pending");
    assert_eq!(request["clientIp"], "127.0.0.1");
    let request_id = request["id"].as_i64().expect("request id");

    // A second pending request for the same client/category conflicts.
    let duplicate = http
        .post(format!("{base}/api/time-requests"))
        .json(&json!({"category": "social", "minutes": 15}))
        .send()
        .await
        .expect("duplicate time request");
    assert_eq!(duplicate.status(), 409);

    let pending = json_of(
        http.get(format!("{base}/api/time-requests?status=pending"))
            .send()
            .await
            .expect("pending"),
    )
    .await;
    assert_eq!(pending.as_array().expect("array").len(), 1);

    let approved = json_of(
        http.post(format!("{base}/api/time-requests/{request_id}/approve"))
            .send()
            .await
            .expect("approve"),
    )
    .await;
    assert_eq!(approved["status"], "approved");

    // 30 approved minutes lift the budget for the rest of the day.
    assert_forwarded(&dns, listen, 3, "social.example.").await;

    // Denying a request that is already decided conflicts.
    let again = http
        .post(format!("{base}/api/time-requests/{request_id}/deny"))
        .send()
        .await
        .expect("deny again");
    assert_eq!(again.status(), 409);

    let _ = std::fs::remove_file(&db);
    let _ = std::fs::remove_file(&qlog);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn household_and_client_pause_block_everything_until_resumed() {
    let db = temp_path("pause-state", "db");
    let api_addr = common::free_tcp_port();
    let ads_list = write_list("ads", "ads.example\n");

    let (upstream, _hits) = common::spawn_counting_sink_upstream();
    let (listen, _shutdown) = common::start_server(upstream, |config| {
        config.state_db = Some(db.clone());
        config.api_listen = Some(api_addr);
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
    let dns = UdpSocket::bind("127.0.0.1:0").await.expect("dns client");

    // Baseline: only the list blocks.
    assert_blocked(&dns, listen, 1, "ads.example.").await;
    assert_forwarded(&dns, listen, 2, "example.com.").await;

    // Household pause cuts everything, even allowlisted/clean names.
    let paused = json_of(
        http.patch(format!("{base}/api/guardian"))
            .json(&json!({"householdPaused": true}))
            .send()
            .await
            .expect("pause"),
    )
    .await;
    assert_eq!(paused["householdPaused"], true);
    assert_blocked(&dns, listen, 3, "example.com.").await;
    assert_blocked(&dns, listen, 4, "ads.example.").await;

    json_of(
        http.patch(format!("{base}/api/guardian"))
            .json(&json!({"householdPaused": false}))
            .send()
            .await
            .expect("resume"),
    )
    .await;
    assert_forwarded(&dns, listen, 5, "example.com.").await;

    // Per-client pause only cuts that client; unknown IPs are unaffected.
    let client = json_of(
        http.post(format!("{base}/api/clients"))
            .json(&json!({"name": "Kid", "ip": "127.0.0.1", "listIds": []}))
            .send()
            .await
            .expect("client"),
    )
    .await;
    let client_id = client["id"].as_i64().expect("client id");
    let paused = json_of(
        http.patch(format!("{base}/api/clients/{client_id}"))
            .json(&json!({"paused": true}))
            .send()
            .await
            .expect("client pause"),
    )
    .await;
    assert_eq!(paused["paused"], true);
    assert_blocked(&dns, listen, 6, "example.com.").await;

    let resumed = json_of(
        http.patch(format!("{base}/api/clients/{client_id}"))
            .json(&json!({"paused": false}))
            .send()
            .await
            .expect("client resume"),
    )
    .await;
    assert_eq!(resumed["paused"], false);
    assert_forwarded(&dns, listen, 7, "example.com.").await;

    let _ = std::fs::remove_file(&db);
}

/// Minimal HTTP/1.1 receiver: returns the body of the first POST it accepts.
async fn webhook_receiver() -> (SocketAddr, tokio::sync::oneshot::Receiver<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let (tx, rx) = tokio::sync::oneshot::channel();

    tokio::spawn(async move {
        let Ok((mut stream, _)) = listener.accept().await else {
            return;
        };
        let mut buffer = Vec::new();
        let mut chunk = [0u8; 4096];
        let (body_start, length) = loop {
            let Ok(read) = stream.read(&mut chunk).await else {
                return;
            };
            if read == 0 {
                return;
            }
            buffer.extend_from_slice(&chunk[..read]);
            if let Some(position) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
                let headers = String::from_utf8_lossy(&buffer[..position]).to_ascii_lowercase();
                let length = headers
                    .lines()
                    .find_map(|line| line.strip_prefix("content-length:"))
                    .and_then(|value| value.trim().parse::<usize>().ok())
                    .unwrap_or(0);
                break (position + 4, length);
            }
        };
        while buffer.len() < body_start + length {
            let Ok(read) = stream.read(&mut chunk).await else {
                return;
            };
            if read == 0 {
                break;
            }
            buffer.extend_from_slice(&chunk[..read]);
        }
        let body = String::from_utf8_lossy(&buffer[body_start..body_start + length]).to_string();
        let _ = stream
            .write_all(b"HTTP/1.1 204 No Content\r\ncontent-length: 0\r\n\r\n")
            .await;
        let _ = tx.send(body);
    });

    (addr, rx)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn repeated_high_risk_attempts_notify_the_webhook() {
    let (hook_addr, hook_body) = webhook_receiver().await;
    let db = temp_path("alert-state", "db");
    let api_addr = common::free_tcp_port();
    let adult_list = write_list("adult", "adult.example\n");

    let (upstream, _hits) = common::spawn_counting_sink_upstream();
    let (listen, _shutdown) = common::start_server(upstream, |config| {
        config.state_db = Some(db.clone());
        config.api_listen = Some(api_addr);
        config.alert_webhook = Some(format!("http://{hook_addr}/hook"));
        config.lists = vec![ListSource {
            url: adult_list,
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

    // Reclassify the seeded list into a high-risk alert category.
    let lists = json_of(
        http.get(format!("{base}/api/lists"))
            .send()
            .await
            .expect("lists"),
    )
    .await;
    let list_id = lists[0]["id"].as_i64().expect("list id");
    let patched = json_of(
        http.patch(format!("{base}/api/lists/{list_id}"))
            .json(&json!({"category": "adult", "action": "block"}))
            .send()
            .await
            .expect("patch list"),
    )
    .await;
    assert_eq!(patched["category"], "adult");

    let dns = UdpSocket::bind("127.0.0.1:0").await.expect("dns client");
    for id in 1..=3 {
        assert_blocked(&dns, listen, id, "adult.example.").await;
    }

    let body = tokio::time::timeout(Duration::from_secs(5), hook_body)
        .await
        .expect("webhook must fire")
        .expect("webhook body");
    let event: Value = serde_json::from_str(&body).expect("webhook json");
    assert_eq!(event["event"], "blocked_attempt");
    assert_eq!(event["category"], "adult");
    assert_eq!(event["client"], "127.0.0.1");
    assert_eq!(event["attempts"], 3);
    assert_eq!(event["domain"], "adult.example");
    assert_eq!(event["allowed"], false);

    let _ = std::fs::remove_file(&db);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn repeated_allowed_risky_queries_notify_the_webhook() {
    let (hook_addr, hook_body) = webhook_receiver().await;
    let db = temp_path("tracked-alert-state", "db");
    let api_addr = common::free_tcp_port();
    let security_list = write_list("security-track", "risky.example\n");

    let (upstream, _hits) = common::spawn_counting_sink_upstream();
    let (listen, _shutdown) = common::start_server(upstream, |config| {
        config.state_db = Some(db.clone());
        config.api_listen = Some(api_addr);
        config.alert_webhook = Some(format!("http://{hook_addr}/hook"));
        config.alert_categories = vec!["security".to_string()];
        config.lists = vec![ListSource {
            url: security_list,
            interval_hours: 24,
            format: "plain".to_string(),
            category: "security".to_string(),
            action: "track".to_string(),
        }];
    })
    .await;

    let http = reqwest::Client::new();
    let base = format!("http://{api_addr}");
    wait_for_api(&http, &base).await;
    let dns = UdpSocket::bind("127.0.0.1:0").await.expect("dns client");
    for id in 1..=3 {
        // Track lists log the category but still forward the answer.
        assert_forwarded(&dns, listen, id, "risky.example.").await;
    }

    let body = tokio::time::timeout(Duration::from_secs(5), hook_body)
        .await
        .expect("allowed-risk webhook must fire")
        .expect("webhook body");
    let event: Value = serde_json::from_str(&body).expect("webhook json");
    assert_eq!(event["event"], "risky_activity");
    assert_eq!(event["allowed"], true);
    assert_eq!(event["category"], "security");
    assert_eq!(event["attempts"], 3);
    assert_eq!(event["domain"], "risky.example");

    let _ = std::fs::remove_file(&db);
}
