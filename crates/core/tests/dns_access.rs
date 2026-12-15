//! Client access control, disallowed domains and per-client rate limiting end
//! to end through the real listener and admin API.

mod common;
mod dns_common;

use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::time::Duration;

use hickory_proto::op::ResponseCode;
use serde_json::json;

use dns_common::{Harness, answer_ip};

fn temp_path(tag: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "ferrous-dns-access-{tag}-{}.db",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&path);
    path
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn client_access_disallowed_domains_and_logging() {
    let db = temp_path("access");
    let log = temp_path("access-log");
    let (upstream, hits) = common::spawn_counting_sink_upstream();
    let harness = Harness::start(upstream, db, |config| {
        config.query_log = Some(log);
        // The config allowlist would normally override blocklists; disallowed
        // domains are checked before filtering and must still refuse it.
        config.allowlist = vec!["blocked.example".to_string()];
    })
    .await;
    let count = || hits.load(Ordering::Relaxed);

    let clean = harness.query_a(1, "clean.example.").await;
    assert_eq!(answer_ip(&clean), Some(common::UPSTREAM_A));
    assert_eq!(count(), 1);

    // Allowed list excludes 127.0.0.1 -> REFUSED before forwarding.
    let saved = harness
        .update_dns(|v| v["allowedClients"] = json!(["192.168.1.0/24"]))
        .await;
    assert_eq!(saved["allowedClients"], json!(["192.168.1.0/24"]));
    let denied = harness.query_a(2, "x.example.").await;
    assert_eq!(denied.metadata.response_code, ResponseCode::Refused);
    assert!(denied.answers.is_empty());
    assert_eq!(count(), 1, "refused client must not reach upstream");
    let entry = harness
        .wait_log_entry(|entry| entry["name"] == "x.example" && entry["blocked"] == true)
        .await;
    assert_eq!(entry["category"], "access");
    assert_eq!(entry["reason"], "access:client");

    // Allowing the loopback range lets it through again.
    harness
        .update_dns(|v| v["allowedClients"] = json!(["127.0.0.0/8"]))
        .await;
    let allowed = harness.query_a(3, "allowed-again.example.").await;
    assert_eq!(answer_ip(&allowed), Some(common::UPSTREAM_A));
    assert_eq!(count(), 2);

    // Disallowed wins even when the client is also allowed.
    harness
        .update_dns(|v| v["disallowedClients"] = json!(["127.0.0.1"]))
        .await;
    let disallowed = harness.query_a(4, "y.example.").await;
    assert_eq!(disallowed.metadata.response_code, ResponseCode::Refused);
    assert_eq!(count(), 2, "disallowed client must win over allowed");

    // Disallowed domains refuse matches and subdomains before filtering.
    let saved = harness
        .update_dns(|v| {
            v["allowedClients"] = json!([]);
            v["disallowedClients"] = json!([]);
            v["disallowedDomains"] = json!(["Blocked.Example."]);
        })
        .await;
    assert_eq!(saved["disallowedDomains"], json!(["blocked.example"]));
    for (id, name) in [(5, "blocked.example."), (6, "sub.blocked.example.")] {
        let refused = harness.query_a(id, name).await;
        assert_eq!(refused.metadata.response_code, ResponseCode::Refused);
        assert!(refused.answers.is_empty(), "{name}");
    }
    assert_eq!(count(), 2, "disallowed domains must not reach upstream");
    let entry = harness
        .wait_log_entry(|entry| entry["name"] == "blocked.example" && entry["blocked"] == true)
        .await;
    assert_eq!(entry["category"], "access");
    assert_eq!(entry["reason"], "access:domain");

    let other = harness.query_a(7, "other.example.").await;
    assert_eq!(answer_ip(&other), Some(common::UPSTREAM_A));
    assert_eq!(count(), 3);
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rate_limit_allows_burst_refuses_excess_and_refills() {
    let db = temp_path("rate");
    let log = temp_path("rate-log");
    let (upstream, hits) = common::spawn_counting_sink_upstream();
    let harness = Harness::start(upstream, db, |config| {
        config.query_log = Some(log);
    })
    .await;
    let count = || hits.load(Ordering::Relaxed);

    let saved = harness
        .update_dns(|v| {
            v["rateLimit"] = json!({ "enabled": true, "requestsPerSecond": 1, "burst": 2 });
        })
        .await;
    assert_eq!(saved["rateLimit"]["requestsPerSecond"], 1);
    assert_eq!(saved["rateLimit"]["burst"], 2);

    let first = harness.query_a(1, "rl1.example.").await;
    assert_eq!(answer_ip(&first), Some(common::UPSTREAM_A));
    let second = harness.query_a(2, "rl2.example.").await;
    assert_eq!(answer_ip(&second), Some(common::UPSTREAM_A));
    assert_eq!(count(), 2, "burst of 2 must pass");

    let limited = harness.query_a(3, "rl3.example.").await;
    assert_eq!(limited.metadata.response_code, ResponseCode::Refused);
    assert!(limited.answers.is_empty());
    assert_eq!(count(), 2, "rate-limited query must not reach upstream");
    let entry = harness
        .wait_log_entry(|entry| entry["name"] == "rl3.example" && entry["blocked"] == true)
        .await;
    assert_eq!(entry["category"], "rate");
    assert_eq!(entry["reason"], "rate:limited");

    // One token refills after a second at 1 rps.
    tokio::time::sleep(Duration::from_millis(1150)).await;
    let refilled = harness.query_a(4, "rl4.example.").await;
    assert_eq!(answer_ip(&refilled), Some(common::UPSTREAM_A));
    assert_eq!(count(), 3, "bucket must refill over time");

    // Disabling the limiter applies live.
    harness
        .update_dns(|v| {
            v["rateLimit"] = json!({ "enabled": false, "requestsPerSecond": 1, "burst": 1 });
        })
        .await;
    let off_one = harness.query_a(5, "off1.example.").await;
    let off_two = harness.query_a(6, "off2.example.").await;
    assert_eq!(answer_ip(&off_one), Some(common::UPSTREAM_A));
    assert_eq!(answer_ip(&off_two), Some(common::UPSTREAM_A));
    assert_eq!(count(), 5);
    harness.stop().await;
}
