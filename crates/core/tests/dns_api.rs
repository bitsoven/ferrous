//! Runtime `/api/dns` settings end to end: seeding/persistence, validation and
//! live cache, IPv6 and rebinding behavior.

mod common;
mod dns_common;

use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::atomic::Ordering;

use hickory_proto::op::ResponseCode;
use hickory_proto::rr::RecordType;
use serde_json::{Value, json};

use dns_common::{Harness, answer_ip, settings_defaults, spawn_mock_upstream, upstream_spec};

type Mutation = Box<dyn Fn(&mut Value)>;

fn temp_path(tag: &str) -> PathBuf {
    let path =
        std::env::temp_dir().join(format!("ferrous-dns-api-{tag}-{}.db", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(path.with_extension("db-shm"));
    let _ = std::fs::remove_file(path.with_extension("db-wal"));
    path
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn settings_seed_from_config_and_persist_across_restart() {
    let db = temp_path("persist");
    let (upstream, _hits) = common::spawn_counting_sink_upstream();
    let harness = Harness::start(upstream, db.clone(), |config| {
        config.cache_capacity = 128;
    })
    .await;

    let defaults = harness.get_dns().await;
    assert_eq!(defaults["upstreams"], json!([upstream_spec(upstream)]));
    assert_eq!(defaults["cache"]["enabled"], true);
    assert_eq!(defaults["cache"]["capacity"], 128);
    assert_eq!(defaults["loadBalance"], "sequential");
    assert_eq!(defaults["enableIpv6"], true);
    assert_eq!(defaults["rateLimit"]["enabled"], false);
    assert_eq!(defaults["rebindingProtection"]["enabled"], false);
    assert!(defaults.get("dnssec").is_none());

    let mut next = settings_defaults();
    next["upstreams"] = json!([upstream_spec(upstream)]);
    next["cache"] = json!({ "enabled": true, "capacity": 64, "minTtl": 30, "maxTtl": 300 });
    next["enableIpv6"] = json!(false);
    next["disallowedDomains"] = json!(["Blocked.Example."]);
    next["loadBalance"] = json!("parallel");
    let saved = harness.put_dns(next).await;
    assert_eq!(saved["cache"]["capacity"], 64);
    assert_eq!(saved["cache"]["minTtl"], 30);
    assert_eq!(saved["enableIpv6"], false);
    assert_eq!(saved["disallowedDomains"], json!(["blocked.example"]));
    assert_eq!(saved["loadBalance"], "parallel");
    harness.stop().await;

    // Restart with different config values: persisted state wins the seed.
    let (other, _hits) = common::spawn_counting_sink_upstream();
    let restarted = Harness::start(other, db.clone(), |config| {
        config.cache_capacity = 999;
    })
    .await;
    let loaded = restarted.get_dns().await;
    assert_eq!(loaded, saved);
    restarted.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn put_rejects_invalid_settings_without_changing_state() {
    let db = temp_path("validate");
    let (upstream, _hits) = common::spawn_counting_sink_upstream();
    let harness = Harness::start(upstream, db, |_| {}).await;
    let before = harness.get_dns().await;
    assert_eq!(before["upstreams"].as_array().expect("upstreams").len(), 1);

    let cases: Vec<(&str, Mutation)> = vec![
        ("empty upstreams", Box::new(|v| v["upstreams"] = json!([]))),
        (
            "bad upstream",
            Box::new(|v| v["upstreams"] = json!(["not-an-address"])),
        ),
        (
            "unsupported scheme",
            Box::new(|v| v["upstreams"] = json!(["http://insecure.example/dns-query"])),
        ),
        (
            "bad fallback",
            Box::new(|v| v["fallbackUpstreams"] = json!(["tls://1.1.1.1:853"])),
        ),
        (
            "bad reverse",
            Box::new(|v| v["privateReverseServers"] = json!(["quic://1.1.1.1:853#x"])),
        ),
        (
            "wildcard per-domain",
            Box::new(|v| {
                v["perDomainUpstreams"] =
                    json!([{ "domain": "*.example.com", "upstreams": ["1.1.1.1:53"] }])
            }),
        ),
        (
            "duplicate per-domain",
            Box::new(|v| {
                v["perDomainUpstreams"] = json!([
                    { "domain": "example.com", "upstreams": ["1.1.1.1:53"] },
                    { "domain": "EXAMPLE.com.", "upstreams": ["9.9.9.9:53"] }
                ])
            }),
        ),
        (
            "empty per-domain upstreams",
            Box::new(|v| {
                v["perDomainUpstreams"] = json!([{ "domain": "example.com", "upstreams": [] }])
            }),
        ),
        (
            "bad allowed client",
            Box::new(|v| v["allowedClients"] = json!(["192.168.1.0/33"])),
        ),
        (
            "bad disallowed client",
            Box::new(|v| v["disallowedClients"] = json!(["not-an-ip"])),
        ),
        (
            "bad disallowed domain",
            Box::new(|v| v["disallowedDomains"] = json!(["https://example.com"])),
        ),
        (
            "bad rebinding domain",
            Box::new(|v| {
                v["rebindingProtection"] =
                    json!({ "enabled": true, "allowedDomains": ["bad domain"] })
            }),
        ),
        (
            "capacity too large",
            Box::new(|v| v["cache"]["capacity"] = json!(1_000_001)),
        ),
        (
            "ttl too large",
            Box::new(|v| v["cache"]["minTtl"] = json!(604_801)),
        ),
        (
            "min over max",
            Box::new(|v| {
                v["cache"]["minTtl"] = json!(100);
                v["cache"]["maxTtl"] = json!(50);
            }),
        ),
        (
            "zero rps",
            Box::new(|v| v["rateLimit"]["requestsPerSecond"] = json!(0)),
        ),
        (
            "zero burst",
            Box::new(|v| v["rateLimit"]["burst"] = json!(0)),
        ),
        (
            "missing field",
            Box::new(|v| {
                v.as_object_mut().expect("object").remove("enableIpv6");
            }),
        ),
        ("unknown field", Box::new(|v| v["dnssec"] = json!(true))),
        (
            "invalid load balance",
            Box::new(|v| v["loadBalance"] = json!("random")),
        ),
    ];

    for (label, mutate) in cases {
        let mut body = before.clone();
        mutate(&mut body);
        let error = harness.put_dns_rejected(body).await;
        let message = error["error"].as_str().expect("error message");
        assert!(
            message.starts_with("invalid:"),
            "{label}: expected invalid error, got {error}"
        );
    }

    let after = harness.get_dns().await;
    assert_eq!(after, before, "rejected updates must not persist");
    let answer = harness.query_a(1, "still-works.example.").await;
    assert_eq!(answer_ip(&answer), Some(common::UPSTREAM_A));
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cache_settings_clamp_disable_and_resize_live() {
    let db = temp_path("cache");
    let (upstream, hits) = common::spawn_counting_sink(60);
    let harness = Harness::start(upstream, db, |_| {}).await;
    let count = || hits.load(Ordering::Relaxed);

    // minTtl raises the stored TTL and extends the cache lifetime.
    harness
        .update_dns(|v| {
            v["cache"] = json!({ "enabled": true, "capacity": 10, "minTtl": 300, "maxTtl": 0 });
        })
        .await;
    let first = harness.query_a(1, "min.example.com.").await;
    assert_eq!(first.answers[0].ttl, 300, "minTtl clamps the response too");
    assert_eq!(count(), 1);
    let cached = harness.query_a(2, "min.example.com.").await;
    assert_eq!(count(), 1, "second query must be cached");
    assert!(
        (295..=300).contains(&cached.answers[0].ttl),
        "minTtl did not clamp cached TTL: {}",
        cached.answers[0].ttl
    );

    // maxTtl lowers both the answer and the stored TTL.
    harness
        .update_dns(|v| {
            v["cache"] = json!({ "enabled": true, "capacity": 10, "minTtl": 0, "maxTtl": 20 });
        })
        .await;
    let max_first = harness.query_a(3, "max.example.com.").await;
    assert_eq!(max_first.answers[0].ttl, 20);
    assert_eq!(count(), 2);
    let cached = harness.query_a(4, "max.example.com.").await;
    assert_eq!(count(), 2);
    assert!(
        cached.answers[0].ttl <= 20,
        "maxTtl did not clamp cached TTL: {}",
        cached.answers[0].ttl
    );

    // Disabling bypasses the existing cache immediately.
    harness
        .update_dns(|v| {
            v["cache"] = json!({ "enabled": false, "capacity": 10, "minTtl": 0, "maxTtl": 0 });
        })
        .await;
    let _ = harness.query_a(5, "min.example.com.").await;
    let _ = harness.query_a(6, "min.example.com.").await;
    assert_eq!(count(), 4, "disabled cache must never serve hits");

    // Capacity 1 evicts the previous entry.
    harness
        .update_dns(|v| {
            v["cache"] = json!({ "enabled": true, "capacity": 1, "minTtl": 0, "maxTtl": 0 });
        })
        .await;
    let _ = harness.query_a(7, "one.example.com.").await;
    let _ = harness.query_a(8, "one.example.com.").await;
    assert_eq!(count(), 5, "one should be cached");
    let _ = harness.query_a(9, "two.example.com.").await;
    assert_eq!(count(), 6);
    let _ = harness.query_a(10, "one.example.com.").await;
    assert_eq!(count(), 7, "capacity 1 must evict the old entry");

    // Resizing up keeps the existing entry.
    harness
        .update_dns(|v| {
            v["cache"] = json!({ "enabled": true, "capacity": 5, "minTtl": 0, "maxTtl": 0 });
        })
        .await;
    let _ = harness.query_a(11, "three.example.com.").await;
    assert_eq!(count(), 8);
    harness
        .update_dns(|v| {
            v["cache"] = json!({ "enabled": true, "capacity": 2, "minTtl": 0, "maxTtl": 0 });
        })
        .await;
    let _ = harness.query_a(12, "three.example.com.").await;
    assert_eq!(count(), 8, "resize must preserve existing entries");

    // Shrinking evicts LRU entries beyond the new capacity.
    let _ = harness.query_a(13, "four.example.com.").await;
    assert_eq!(count(), 9);
    let _ = harness.query_a(14, "five.example.com.").await;
    assert_eq!(count(), 10);
    let _ = harness.query_a(15, "three.example.com.").await;
    assert_eq!(count(), 11, "three was LRU and must have been evicted");
    let _ = harness.query_a(16, "five.example.com.").await;
    assert_eq!(count(), 11, "five is still within capacity 2");
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ipv6_toggle_answers_nodata_without_forwarding() {
    let db = temp_path("ipv6");
    let (upstream, hits) = spawn_mock_upstream(Ipv4Addr::new(203, 0, 113, 31), 60);
    let harness = Harness::start(upstream, db, |_| {}).await;
    let count = || hits.load(Ordering::Relaxed);

    let on = harness.query(1, "on.example.com.", RecordType::AAAA).await;
    assert_eq!(on.metadata.response_code, ResponseCode::NoError);
    assert_eq!(answer_ip(&on), Some(Ipv4Addr::new(203, 0, 113, 31)));
    assert_eq!(count(), 1);

    let saved = harness.update_dns(|v| v["enableIpv6"] = json!(false)).await;
    assert_eq!(saved["enableIpv6"], false);

    let off = harness.query(2, "off.example.com.", RecordType::AAAA).await;
    assert_eq!(off.metadata.response_code, ResponseCode::NoError);
    assert!(off.answers.is_empty(), "AAAA must be empty NODATA");
    assert_eq!(count(), 1, "disabled AAAA must not reach the upstream");

    // Cached AAAA from before the toggle is also suppressed.
    let cached_off = harness.query(3, "on.example.com.", RecordType::AAAA).await;
    assert_eq!(cached_off.metadata.response_code, ResponseCode::NoError);
    assert!(cached_off.answers.is_empty());
    assert_eq!(count(), 1);

    // Other types are unaffected.
    let a = harness.query_a(4, "off.example.com.").await;
    assert_eq!(answer_ip(&a), Some(Ipv4Addr::new(203, 0, 113, 31)));
    assert_eq!(count(), 2);

    // Toggling back on forwards AAAA again.
    harness.update_dns(|v| v["enableIpv6"] = json!(true)).await;
    let again = harness
        .query(5, "again.example.com.", RecordType::AAAA)
        .await;
    assert_eq!(answer_ip(&again), Some(Ipv4Addr::new(203, 0, 113, 31)));
    assert_eq!(count(), 3);
    harness.stop().await;
}
