//! End-to-end admin additions: query-log settings/search/anonymization and
//! timed household/client pauses through the running server.

mod common;

use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;

use hickory_proto::op::Message;
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{RData, RecordType};
use serde_json::{Value, json};
use tokio::net::UdpSocket;

fn temp_path(tag: &str, ext: &str) -> PathBuf {
    let path =
        std::env::temp_dir().join(format!("ferrous-adminq-{tag}-{}.{ext}", std::process::id()));
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
    }
    path
}

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs() as i64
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

fn answer_ip(message: &Message) -> Option<Ipv4Addr> {
    match message.answers.first().map(|record| &record.data) {
        Some(RData::A(A(ip))) => Some(*ip),
        _ => None,
    }
}

async fn dns_answers(
    client: &UdpSocket,
    listen: SocketAddr,
    id: u16,
    name: &str,
) -> Option<Ipv4Addr> {
    let payload = common::query_bytes(id, name, RecordType::A);
    answer_ip(&common::ask(client, &payload, listen, id).await)
}

fn old_row_count(db: &PathBuf, cutoff: i64) -> i64 {
    let conn = rusqlite::Connection::open(db).expect("open log");
    conn.query_row(
        "SELECT count(*) FROM queries WHERE ts < ?1",
        [cutoff],
        |row| row.get(0),
    )
    .expect("count old rows")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn querylog_settings_search_anonymization_and_live_retention() {
    let db = temp_path("settings-state", "db");
    let qlog = temp_path("settings-log", "db");
    let api_addr = common::free_tcp_port();
    let (upstream, _hits) = common::spawn_counting_sink_upstream();
    let (listen, _shutdown) = common::start_server(upstream, |config| {
        config.state_db = Some(db.clone());
        config.query_log = Some(qlog.clone());
        config.query_log_retention_days = 14;
        config.api_listen = Some(api_addr);
    })
    .await;

    let http = reqwest::Client::new();
    let base = format!("http://{api_addr}");
    wait_for_api(&http, &base).await;

    // Seeded from query_log_retention_days on first start.
    let settings = json_of(
        http.get(format!("{base}/api/querylog/settings"))
            .send()
            .await
            .expect("settings"),
    )
    .await;
    assert_eq!(
        settings,
        json!({ "retentionDays": 14, "anonymizeClients": false })
    );

    // Extend retention to 30 days; an old row seeded before the next batch stays.
    let updated = json_of(
        http.put(format!("{base}/api/querylog/settings"))
            .json(&json!({ "retentionDays": 30, "anonymizeClients": true }))
            .send()
            .await
            .expect("put settings"),
    )
    .await;
    assert_eq!(
        updated,
        json!({ "retentionDays": 30, "anonymizeClients": true })
    );

    let old_ts = now_unix() - 20 * 86_400;
    {
        let conn = rusqlite::Connection::open(&qlog).expect("open log");
        conn.execute(
            "INSERT INTO queries(ts, client, name, qtype, rcode, blocked, latency_us)
             VALUES (?1, '127.0.0.1', 'old.example', 1, 0, 0, 10)",
            [old_ts],
        )
        .expect("seed old row");
    }

    let dns = UdpSocket::bind("127.0.0.1:0").await.expect("dns client");
    assert_eq!(
        dns_answers(&dns, listen, 1, "tracker.example.com.").await,
        Some(common::UPSTREAM_A)
    );

    let mut page = json!({ "total": 0 });
    for _ in 0..60 {
        page = json_of(
            http.get(format!("{base}/api/querylog?q=tracker"))
                .send()
                .await
                .expect("querylog"),
        )
        .await;
        if page["total"].as_u64().unwrap_or(0) >= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(page["entries"][0]["name"], "tracker.example.com");
    assert_eq!(
        page["entries"][0]["client"], "127.0.0.0",
        "anonymization applies live to query log responses"
    );
    // The 20-day-old row survives while retention is 30 days.
    assert_eq!(old_row_count(&qlog, now_unix() - 10 * 86_400), 1);

    // While anonymized, raw client filtering is rejected and client search
    // cannot match raw IP columns.
    let client_filter = http
        .get(format!("{base}/api/querylog?client=127.0.0.1"))
        .send()
        .await
        .expect("client filter");
    assert_eq!(
        client_filter.status(),
        400,
        "anonymized client filter must be rejected"
    );
    let raw_ip_search = json_of(
        http.get(format!("{base}/api/querylog?q=127.0.0.1"))
            .send()
            .await
            .expect("raw ip search"),
    )
    .await;
    assert_eq!(
        raw_ip_search["total"], 0,
        "anonymized search must not match raw client IPs"
    );

    // Search is case-insensitive substring matching on domain/reason.
    let search = json_of(
        http.get(format!("{base}/api/querylog?q=TRACKER"))
            .send()
            .await
            .expect("search"),
    )
    .await;
    assert_eq!(search["total"], 1);
    assert_eq!(search["entries"][0]["name"], "tracker.example.com");
    let missing = json_of(
        http.get(format!("{base}/api/querylog?q=nomatch"))
            .send()
            .await
            .expect("search miss"),
    )
    .await;
    assert_eq!(missing["total"], 0);

    // API-added list locations must be public http(s) URLs; local paths and
    // private literal hosts are rejected before anything is stored.
    for bad_url in [
        "http://127.0.0.1/list.txt",
        "http://192.168.1.10/list.txt",
        "http://[::1]/list.txt",
        "/tmp/local-list.txt",
        "ftp://lists.example/list.txt",
    ] {
        let response = http
            .post(format!("{base}/api/lists"))
            .json(&json!({ "url": bad_url }))
            .send()
            .await
            .expect("bad list url");
        assert_eq!(response.status(), 400, "{bad_url}");
    }

    // Stats expose topQueried and anonymize topClients keys.
    let stats = json_of(
        http.get(format!("{base}/api/stats?days=7"))
            .send()
            .await
            .expect("stats"),
    )
    .await;
    assert!(
        stats["topQueried"]
            .as_array()
            .expect("topQueried")
            .iter()
            .any(|item| item["key"] == "tracker.example.com")
    );
    assert!(
        stats["topClients"]
            .as_array()
            .expect("topClients")
            .iter()
            .all(|item| item["key"] != "127.0.0.1"),
        "topClients must be masked: {}",
        stats["topClients"]
    );
    assert!(
        stats["topClients"]
            .as_array()
            .expect("topClients")
            .iter()
            .any(|item| item["key"] == "127.0.0.0")
    );

    // Shorter retention takes effect for the running writer on its next batch.
    let shortened = json_of(
        http.put(format!("{base}/api/querylog/settings"))
            .json(&json!({ "retentionDays": 7, "anonymizeClients": false }))
            .send()
            .await
            .expect("shorten retention"),
    )
    .await;
    assert_eq!(shortened["retentionDays"], 7);
    assert_eq!(shortened["anonymizeClients"], false);

    assert_eq!(
        dns_answers(&dns, listen, 2, "second.example.com.").await,
        Some(common::UPSTREAM_A)
    );
    let mut pruned = false;
    for _ in 0..60 {
        if old_row_count(&qlog, now_unix() - 6 * 86_400) == 0 {
            pruned = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        pruned,
        "changed retention must prune old rows on next batch"
    );

    // Turning anonymization off restores raw client IPs immediately.
    json_of(
        http.put(format!("{base}/api/querylog/settings"))
            .json(&json!({ "retentionDays": 7, "anonymizeClients": false }))
            .send()
            .await
            .expect("disable anonymize"),
    )
    .await;
    let raw = json_of(
        http.get(format!("{base}/api/querylog?q=tracker"))
            .send()
            .await
            .expect("raw querylog"),
    )
    .await;
    assert_eq!(raw["entries"][0]["client"], "127.0.0.1");
    let raw_ip_search = json_of(
        http.get(format!("{base}/api/querylog?q=127.0.0.1"))
            .send()
            .await
            .expect("raw ip search"),
    )
    .await;
    assert!(
        raw_ip_search["total"].as_u64().unwrap_or(0) >= 1,
        "client search works again once anonymization is disabled"
    );
    let client_filter = json_of(
        http.get(format!("{base}/api/querylog?client=127.0.0.1"))
            .send()
            .await
            .expect("client filter"),
    )
    .await;
    assert!(client_filter["total"].as_u64().unwrap_or(0) >= 1);

    // Invalid settings are rejected and leave the saved values untouched.
    for body in [
        json!({ "retentionDays": 0, "anonymizeClients": false }),
        json!({ "retentionDays": 366, "anonymizeClients": false }),
        json!({ "retentionDays": 7, "anonymizeClients": "yes" }),
    ] {
        let response = http
            .put(format!("{base}/api/querylog/settings"))
            .json(&body)
            .send()
            .await
            .expect("invalid settings");
        assert_eq!(response.status(), 400, "{body}");
    }

    // Persisted in the state database for the next start.
    let conn = rusqlite::Connection::open(&db).expect("open state db");
    let stored: (i64, i64) = conn
        .query_row(
            "SELECT retention_days, anonymize_clients FROM querylog_settings WHERE id = 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .expect("stored settings");
    assert_eq!(stored, (7, 0));

    let _ = std::fs::remove_file(&db);
    let _ = std::fs::remove_file(&qlog);
}
