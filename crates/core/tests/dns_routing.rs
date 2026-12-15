//! Live upstream routing: per-domain lists, fallback, private reverse servers
//! and parallel load balancing against mock upstreams.

mod common;
mod dns_common;

use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use hickory_proto::op::ResponseCode;
use hickory_proto::rr::RecordType;
use serde_json::json;

use dns_common::{
    Harness, answer_ip, dead_upstream, spawn_delayed_upstream, spawn_mock_upstream,
    spawn_silent_upstream, upstream_spec,
};

fn temp_path(tag: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "ferrous-dns-routing-{tag}-{}.db",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&path);
    path
}

fn ip(last: u8) -> Ipv4Addr {
    Ipv4Addr::new(203, 0, 113, last)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn per_domain_fallback_and_private_reverse_apply_live() {
    let db = temp_path("routing");
    let (general, _) = spawn_mock_upstream(ip(11), 60);
    let (corp, _) = spawn_mock_upstream(ip(12), 60);
    let (deep, _) = spawn_mock_upstream(ip(13), 60);
    let (fallback, _) = spawn_mock_upstream(ip(14), 60);
    let (reverse, _) = spawn_mock_upstream(ip(15), 60);
    let dead = dead_upstream();

    let harness = Harness::start(dead, db, |_| {}).await;
    let saved = harness
        .update_dns(|v| {
            v["upstreams"] = json!([upstream_spec(general)]);
            v["fallbackUpstreams"] = json!([upstream_spec(fallback)]);
            v["perDomainUpstreams"] = json!([
                { "domain": "Corp.Example.", "upstreams": [upstream_spec(corp)] },
                { "domain": "deep.corp.example", "upstreams": [upstream_spec(deep)] },
                { "domain": "broken.example", "upstreams": [upstream_spec(dead)] }
            ]);
            v["privateReverseServers"] = json!([upstream_spec(reverse)]);
        })
        .await;
    assert_eq!(saved["perDomainUpstreams"][0]["domain"], "corp.example");

    let answer = harness.query_a(1, "www.example.com.").await;
    assert_eq!(answer_ip(&answer), Some(ip(11)));

    // Per-domain matches the apex and subdomains; longest suffix wins.
    for (id, name, expected) in [
        (2, "corp.example.", 12),
        (3, "x.corp.example.", 12),
        (4, "deep.corp.example.", 13),
        (5, "a.deep.corp.example.", 13),
        (6, "notcorp.example.", 11),
    ] {
        let answer = harness.query_a(id, name).await;
        assert_eq!(answer_ip(&answer), Some(ip(expected)), "{name}");
    }

    // A failing per-domain list uses fallbackUpstreams, not the global list.
    let broken = harness.query_a(7, "broken.example.").await;
    assert_eq!(answer_ip(&broken), Some(ip(14)));

    // A failing global list uses fallbackUpstreams too.
    harness
        .update_dns(|v| {
            v["upstreams"] = json!([upstream_spec(dead)]);
        })
        .await;
    let global_fallback = harness.query_a(8, "global.example.").await;
    assert_eq!(answer_ip(&global_fallback), Some(ip(14)));

    // Private PTR goes to privateReverseServers; public and malformed PTR names
    // fall back to the normal routing.
    harness
        .update_dns(|v| {
            v["upstreams"] = json!([upstream_spec(general)]);
        })
        .await;
    let private_ptr = harness
        .query(9, "5.1.168.192.in-addr.arpa.", RecordType::PTR)
        .await;
    assert_eq!(answer_ip(&private_ptr), Some(ip(15)));
    let public_ptr = harness
        .query(10, "5.113.0.203.in-addr.arpa.", RecordType::PTR)
        .await;
    assert_eq!(answer_ip(&public_ptr), Some(ip(11)));
    let malformed_ptr = harness
        .query(11, "999.1.168.192.in-addr.arpa.", RecordType::PTR)
        .await;
    assert_eq!(answer_ip(&malformed_ptr), Some(ip(11)));
    let non_ptr = harness.query_a(12, "5.1.168.192.in-addr.arpa.").await;
    assert_eq!(answer_ip(&non_ptr), Some(ip(11)));

    // Private reverse list failing uses the shared fallback list.
    harness
        .update_dns(|v| {
            v["privateReverseServers"] = json!([upstream_spec(dead)]);
        })
        .await;
    let reverse_fallback = harness
        .query(13, "1.1.168.192.in-addr.arpa.", RecordType::PTR)
        .await;
    assert_eq!(answer_ip(&reverse_fallback), Some(ip(14)));
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn parallel_races_upstreams_and_does_not_wait_for_slow_losers() {
    let db = temp_path("parallel");
    let (fast, fast_hits) = spawn_mock_upstream(ip(21), 60);
    let silent = spawn_silent_upstream();
    let (delayed, _) = spawn_delayed_upstream(ip(22), 60, Duration::from_millis(1200));
    let dead = dead_upstream();

    let harness = Harness::start(fast, db, |_| {}).await;
    harness
        .update_dns(|v| {
            v["upstreams"] = json!([upstream_spec(silent), upstream_spec(fast)]);
            v["loadBalance"] = json!("parallel");
        })
        .await;

    // Sequential would wait the full 2s upstream timeout on the silent server.
    let started = Instant::now();
    let answer = harness.query_a(1, "silent-race.example.").await;
    let elapsed = started.elapsed();
    assert_eq!(answer_ip(&answer), Some(ip(21)));
    assert!(
        elapsed < Duration::from_millis(1500),
        "parallel waited for the silent upstream: {elapsed:?}"
    );
    assert_eq!(fast_hits.load(Ordering::Relaxed), 1);

    // A dead port and a 1.2s-delayed server must not delay the fast winner.
    harness
        .update_dns(|v| {
            v["upstreams"] = json!([
                upstream_spec(dead),
                upstream_spec(delayed),
                upstream_spec(fast)
            ]);
        })
        .await;
    let started = Instant::now();
    let answer = harness.query_a(2, "delayed-race.example.").await;
    let elapsed = started.elapsed();
    assert_eq!(answer_ip(&answer), Some(ip(21)), "fast upstream must win");
    assert!(
        elapsed < Duration::from_millis(1000),
        "parallel waited for a slow loser: {elapsed:?}"
    );
    assert_eq!(fast_hits.load(Ordering::Relaxed), 2);

    // When every primary fails, fallback is raced next.
    harness
        .update_dns(|v| {
            v["upstreams"] = json!([upstream_spec(dead), upstream_spec(dead)]);
            v["fallbackUpstreams"] = json!([upstream_spec(fast)]);
        })
        .await;
    let fallback = harness.query_a(3, "parallel-fallback.example.").await;
    assert_eq!(answer_ip(&fallback), Some(ip(21)));
    assert_eq!(fast_hits.load(Ordering::Relaxed), 3);

    // Sequential stays in configured order and skips failing entries.
    let (seq_first, _) = spawn_mock_upstream(ip(31), 60);
    let (seq_second, _) = spawn_mock_upstream(ip(32), 60);
    harness
        .update_dns(|v| {
            v["upstreams"] = json!([upstream_spec(seq_first), upstream_spec(seq_second)]);
            v["fallbackUpstreams"] = json!([]);
            v["loadBalance"] = json!("sequential");
        })
        .await;
    let first = harness.query_a(4, "sequential-order.example.").await;
    assert_eq!(answer_ip(&first), Some(ip(31)));
    harness
        .update_dns(|v| {
            v["upstreams"] = json!([upstream_spec(dead), upstream_spec(seq_second)]);
        })
        .await;
    let second = harness.query_a(5, "sequential-skip.example.").await;
    assert_eq!(second.metadata.response_code, ResponseCode::NoError);
    assert_eq!(answer_ip(&second), Some(ip(32)));
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rebinding_protection_blocks_private_answers_live() {
    let db = temp_path("rebind");
    let log = temp_path("rebind-log");
    let private_ip = Ipv4Addr::new(192, 168, 1, 5);
    let public_ip = Ipv4Addr::new(203, 0, 113, 5);
    let (private_upstream, private_hits) = spawn_mock_upstream(private_ip, 60);
    let (public_upstream, public_hits) = spawn_mock_upstream(public_ip, 60);
    let harness = Harness::start(private_upstream, db, |config| {
        config.query_log = Some(log);
    })
    .await;
    let pcount = || private_hits.load(Ordering::Relaxed);
    let pubcount = || public_hits.load(Ordering::Relaxed);

    // Protection is off by default: the private answer is forwarded and cached.
    let allowed_by_default = harness.query_a(1, "cached.example.").await;
    assert_eq!(answer_ip(&allowed_by_default), Some(private_ip));
    assert_eq!(pcount(), 1);
    let _ = harness.query_a(2, "cached.example.").await;
    assert_eq!(pcount(), 1, "private answer should be cached while off");

    let saved = harness
        .update_dns(|v| {
            v["rebindingProtection"] =
                json!({ "enabled": true, "allowedDomains": ["Allowed.Example."] });
        })
        .await;
    assert_eq!(
        saved["rebindingProtection"]["allowedDomains"],
        json!(["allowed.example"])
    );

    // A cached private answer must not be served once protection is on.
    let blocked = harness.query_a(3, "cached.example.").await;
    assert_eq!(blocked.metadata.response_code, ResponseCode::Refused);
    assert!(blocked.answers.is_empty());
    assert_eq!(pcount(), 1);
    let entry = harness
        .wait_log_entry(|entry| entry["name"] == "cached.example" && entry["blocked"] == true)
        .await;
    assert_eq!(entry["category"], "rebinding");
    assert_eq!(entry["reason"], "rebinding:private");

    // Allowlisted domain and its subdomains pass.
    let allowed = harness.query_a(4, "allowed.example.").await;
    assert_eq!(answer_ip(&allowed), Some(private_ip));
    let allowed_sub = harness.query_a(5, "sub.allowed.example.").await;
    assert_eq!(answer_ip(&allowed_sub), Some(private_ip));
    assert_eq!(pcount(), 3);

    // Fresh private answers are refused and never cached.
    let evil = harness.query_a(6, "evil.example.").await;
    assert_eq!(evil.metadata.response_code, ResponseCode::Refused);
    assert!(evil.answers.is_empty());
    assert_eq!(pcount(), 4);
    let evil_again = harness.query_a(7, "evil.example.").await;
    assert_eq!(evil_again.metadata.response_code, ResponseCode::Refused);
    assert_eq!(pcount(), 5, "refused private answer must not be cached");

    // A lookalike name that is not a subdomain of the allowed suffix blocks.
    let lookalike = harness.query_a(8, "notallowed.example.").await;
    assert_eq!(lookalike.metadata.response_code, ResponseCode::Refused);
    assert_eq!(pcount(), 6);

    // Public answers pass; switching upstreams also applies live.
    let saved = harness
        .update_dns(|v| v["upstreams"] = json!([upstream_spec(public_upstream)]))
        .await;
    assert_eq!(saved["rebindingProtection"]["enabled"], true);
    let public = harness.query_a(9, "public.example.").await;
    assert_eq!(public.metadata.response_code, ResponseCode::NoError);
    assert_eq!(answer_ip(&public), Some(public_ip));
    assert_eq!(pubcount(), 1);
    harness.stop().await;
}
