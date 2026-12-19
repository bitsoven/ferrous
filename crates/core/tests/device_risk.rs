//! End-to-end device risk report API over a real DNS server and query log.

mod common;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ferrous_core::config::ListSource;
use hickory_proto::op::Message;
use hickory_proto::rr::RecordType;
use serde_json::{Value, json};
use tokio::net::UdpSocket;

fn temp_path(tag: &str, ext: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos())
        .unwrap_or(0);
    std::env::temp_dir().join(format!(
        "ferrous-device-risk-{tag}-{}-{nanos}.{ext}",
        std::process::id()
    ))
}

fn list_file(tag: &str, content: &str) -> String {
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

async fn wait_for_api(http: &reqwest::Client, base: &str) {
    for _ in 0..80 {
        if let Ok(response) = http.get(format!("{base}/api/status")).send().await
            && response.status().is_success()
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("admin API never became ready");
}

async fn query(dns: &UdpSocket, listen: SocketAddr, id: u16, name: &str) -> Message {
    let payload = common::query_bytes(id, name, RecordType::A);
    common::ask(dns, &payload, listen, id).await
}

async fn wait_for_device(http: &reqwest::Client, base: &str, key: &str) -> Value {
    for _ in 0..120 {
        let devices = json_of(
            http.get(format!("{base}/api/devices"))
                .send()
                .await
                .expect("devices"),
        )
        .await;
        if let Some(device) = devices
            .as_array()
            .and_then(|list| list.iter().find(|device| device["key"] == key))
        {
            return device.clone();
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("device {key} never appeared");
}

fn cleanup(paths: &[&PathBuf]) {
    for path in paths {
        for suffix in ["", "-wal", "-shm"] {
            let mut name = path.as_os_str().to_os_string();
            name.push(suffix);
            let _ = std::fs::remove_file(name);
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn device_risk_reports_allowed_and_blocked_risky_activity() {
    let db = temp_path("state", "db");
    let qlog = temp_path("queries", "db");
    let adult = list_file("adult", "blocked-risk.example\n");
    let security = list_file("security", "tracked-risk.example\n");
    let (upstream, _hits) = common::spawn_counting_sink_upstream();
    let api_addr = common::free_tcp_port();
    let (listen, shutdown) = common::start_server(upstream, |config| {
        config.state_db = Some(db.clone());
        config.query_log = Some(qlog.clone());
        config.api_listen = Some(api_addr);
        config.lists = vec![
            ListSource {
                url: adult.clone(),
                interval_hours: 24,
                format: "plain".to_string(),
                category: "adult".to_string(),
                action: "block".to_string(),
            },
            ListSource {
                url: security.clone(),
                interval_hours: 24,
                format: "plain".to_string(),
                category: "security".to_string(),
                action: "track".to_string(),
            },
        ];
    })
    .await;

    let http = reqwest::Client::new();
    let base = format!("http://{api_addr}");
    wait_for_api(&http, &base).await;
    let dns = UdpSocket::bind("127.0.0.1:0").await.expect("dns client");

    let tracked = query(&dns, listen, 1, "tracked-risk.example.").await;
    assert_eq!(tracked.answers.len(), 1, "tracked list must not block");
    let blocked = query(&dns, listen, 2, "blocked-risk.example.").await;
    assert_eq!(blocked.answers.len(), 1, "blocked answers with A 0.0.0.0");
    query(&dns, listen, 3, "tracked-risk.example.").await;

    let device = wait_for_device(&http, &base, "ip:127.0.0.1").await;
    assert_eq!(device["sources"], json!(["dns"]));

    let mut risk = json!({});
    for _ in 0..80 {
        let response = http
            .get(format!("{base}/api/devices/ip:127.0.0.1/risk?days=7"))
            .send()
            .await
            .expect("risk request");
        if response.status().is_success() {
            risk = json_of(response).await;
        }
        if risk["totalQueries"].as_u64().unwrap_or(0) >= 3 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(risk["days"], 7);
    assert_eq!(risk["totalQueries"], 3);
    assert_eq!(risk["blockedQueries"], 1);
    assert_eq!(risk["riskyQueries"], 3);
    assert_eq!(risk["riskyBlocked"], 1);

    let categories = risk["categories"].as_array().expect("categories");
    let security_category = categories
        .iter()
        .find(|category| category["category"] == "security")
        .expect("security category");
    assert_eq!(security_category["queries"], 2);
    assert_eq!(security_category["blocked"], 0);
    assert_eq!(security_category["allowed"], 2);
    assert_eq!(security_category["risky"], true);
    let adult_category = categories
        .iter()
        .find(|category| category["category"] == "adult")
        .expect("adult category");
    assert_eq!(adult_category["blocked"], 1);

    let risky_domains = risk["riskyDomains"].as_array().expect("risky domains");
    assert!(
        risky_domains
            .iter()
            .any(|domain| domain["domain"] == "tracked-risk.example" && domain["allowed"] == 2)
    );
    assert!(
        risky_domains
            .iter()
            .any(|domain| domain["domain"] == "blocked-risk.example" && domain["blocked"] == 1)
    );
    let new_domains = risk["newDomains"].as_array().expect("new domains");
    assert_eq!(new_domains.len(), 2);
    assert!(
        new_domains
            .iter()
            .all(|domain| domain["newInPeriod"] == true)
    );
    let recent = risk["recentRisky"].as_array().expect("recent risky");
    assert_eq!(recent.len(), 3);
    assert!(recent.iter().any(|row| row["blocked"] == true));
    assert!(
        recent
            .iter()
            .any(|row| row["category"] == "security" && row["blocked"] == false)
    );

    // Unknown device is 404.
    let unknown = http
        .get(format!("{base}/api/devices/ip:203.0.113.9/risk"))
        .send()
        .await
        .expect("unknown request");
    assert_eq!(unknown.status(), 404);

    // Anonymization must not leak per-device history through this endpoint.
    let updated = http
        .put(format!("{base}/api/querylog/settings"))
        .json(&json!({ "retentionDays": 7, "anonymizeClients": true }))
        .send()
        .await
        .expect("settings");
    assert!(updated.status().is_success());
    let denied = http
        .get(format!("{base}/api/devices/ip:127.0.0.1/risk"))
        .send()
        .await
        .expect("denied request");
    assert_eq!(denied.status(), 400);

    shutdown.send(()).ok();
    tokio::time::sleep(Duration::from_millis(100)).await;
    cleanup(&[&db, &qlog]);
    let _ = std::fs::remove_file(adult);
    let _ = std::fs::remove_file(security);
}
