//! End-to-end timed pauses: expiry at startup and live API pause/resume.

mod common;

use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;

use ferrous_core::Store;
use hickory_proto::op::Message;
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{RData, RecordType};
use serde_json::{Value, json};
use tokio::net::UdpSocket;

fn temp_path(tag: &str, ext: &str) -> PathBuf {
    let path =
        std::env::temp_dir().join(format!("ferrous-adminp-{tag}-{}.{ext}", std::process::id()));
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn timed_pauses_expire_at_startup_and_apply_live() {
    let db = temp_path("pause-state", "db");
    let api_addr = common::free_tcp_port();
    let expired = now_unix() - 30;
    {
        let store = Store::open(Some(&db)).expect("seed store");
        let list = store
            .insert_list("https://ads.test/list.txt", "plain", 24, "ads", "block")
            .expect("list");
        let client = store
            .insert_client("Kid", "127.0.0.1".parse().expect("ip"), &[list.id])
            .expect("client");
        store
            .pause_client_until(client.id, expired)
            .expect("expired client pause");
        store
            .set_household_paused_until(expired)
            .expect("expired household pause");
    }

    let (upstream, _hits) = common::spawn_counting_sink_upstream();
    let (listen, _shutdown) = common::start_server(upstream, |config| {
        config.state_db = Some(db.clone());
        config.api_listen = Some(api_addr);
    })
    .await;
    let http = reqwest::Client::new();
    let base = format!("http://{api_addr}");
    wait_for_api(&http, &base).await;
    let dns = UdpSocket::bind("127.0.0.1:0").await.expect("dns client");

    // Expired timers from the DB do not block and are reported as inactive.
    let guardian = json_of(
        http.get(format!("{base}/api/guardian"))
            .send()
            .await
            .expect("guardian"),
    )
    .await;
    assert_eq!(guardian["householdPaused"], false);
    assert_eq!(guardian["householdPausedUntilUnix"], Value::Null);
    let clients = json_of(
        http.get(format!("{base}/api/clients"))
            .send()
            .await
            .expect("clients"),
    )
    .await;
    let client_id = clients[0]["id"].as_i64().expect("client id");
    assert_eq!(clients[0]["paused"], false);
    assert_eq!(clients[0]["pausedUntilUnix"], Value::Null);
    assert_eq!(
        dns_answers(&dns, listen, 1, "clean.example.").await,
        Some(common::UPSTREAM_A),
        "expired pauses must allow queries"
    );

    // Timed household pause blocks everything until deleted.
    let paused = json_of(
        http.post(format!("{base}/api/guardian/pause"))
            .json(&json!({ "minutes": 5 }))
            .send()
            .await
            .expect("household pause"),
    )
    .await;
    assert_eq!(paused["householdPaused"], true);
    let until = paused["householdPausedUntilUnix"]
        .as_i64()
        .expect("household until");
    assert!(until > now_unix() + 4 * 60);
    assert_eq!(
        dns_answers(&dns, listen, 2, "clean.example.").await,
        Some(Ipv4Addr::UNSPECIFIED)
    );
    let resumed = json_of(
        http.delete(format!("{base}/api/guardian/pause"))
            .send()
            .await
            .expect("household resume"),
    )
    .await;
    assert_eq!(resumed["householdPaused"], false);
    assert_eq!(resumed["householdPausedUntilUnix"], Value::Null);
    assert_eq!(
        dns_answers(&dns, listen, 3, "clean.example.").await,
        Some(common::UPSTREAM_A)
    );

    // Timed per-client pause blocks that client until deleted.
    let paused = json_of(
        http.post(format!("{base}/api/clients/{client_id}/pause"))
            .json(&json!({ "minutes": 5 }))
            .send()
            .await
            .expect("client pause"),
    )
    .await;
    assert_eq!(paused["paused"], true);
    let until = paused["pausedUntilUnix"].as_i64().expect("client until");
    assert!(until > now_unix() + 4 * 60);
    assert_eq!(
        dns_answers(&dns, listen, 4, "clean.example.").await,
        Some(Ipv4Addr::UNSPECIFIED)
    );
    let resumed = json_of(
        http.delete(format!("{base}/api/clients/{client_id}/pause"))
            .send()
            .await
            .expect("client resume"),
    )
    .await;
    assert_eq!(resumed["paused"], false);
    assert_eq!(resumed["pausedUntilUnix"], Value::Null);
    assert_eq!(
        dns_answers(&dns, listen, 5, "clean.example.").await,
        Some(common::UPSTREAM_A)
    );

    // PATCH paused=true stays indefinite; invalid minutes and unknown ids fail.
    let indefinite = json_of(
        http.patch(format!("{base}/api/clients/{client_id}"))
            .json(&json!({ "paused": true }))
            .send()
            .await
            .expect("indefinite pause"),
    )
    .await;
    assert_eq!(indefinite["paused"], true);
    assert_eq!(indefinite["pausedUntilUnix"], Value::Null);
    assert_eq!(
        dns_answers(&dns, listen, 6, "clean.example.").await,
        Some(Ipv4Addr::UNSPECIFIED)
    );
    let bad = http
        .post(format!("{base}/api/guardian/pause"))
        .json(&json!({ "minutes": 0 }))
        .send()
        .await
        .expect("bad minutes");
    assert_eq!(bad.status(), 400);
    let bad = http
        .post(format!("{base}/api/clients/{client_id}/pause"))
        .json(&json!({ "minutes": 10_081 }))
        .send()
        .await
        .expect("bad minutes");
    assert_eq!(bad.status(), 400);
    let missing = http
        .post(format!("{base}/api/clients/99999/pause"))
        .json(&json!({ "minutes": 5 }))
        .send()
        .await
        .expect("missing client");
    assert_eq!(missing.status(), 404);

    let _ = std::fs::remove_file(&db);
}
