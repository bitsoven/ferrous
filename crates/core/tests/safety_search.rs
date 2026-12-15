//! End to end: Safe Search enforcement, live toggling and rewrite precedence.

mod common;
mod safety_support;

use std::net::Ipv4Addr;

use hickory_proto::op::ResponseCode;
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{RData, RecordType};
use serde_json::{Value, json};
use tokio::net::UdpSocket;

use safety_support::{
    json_of, only_rdata, query, question_name, spawn_mock_upstream, temp_path, wait_for_api,
    wait_for_log_entry,
};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn safe_search_maps_services_toggles_live_and_rewrites_win() {
    let db = temp_path("safety-state", "db");
    let qlog = temp_path("safety-queries", "db");
    let api_addr = common::free_tcp_port();
    let (upstream, seen) = spawn_mock_upstream();
    let (listen, _shutdown) = common::start_server(upstream, |config| {
        config.state_db = Some(db.clone());
        config.query_log = Some(qlog.clone());
        config.api_listen = Some(api_addr);
    })
    .await;

    let http = reqwest::Client::new();
    let base = format!("http://{api_addr}");
    wait_for_api(&http, &base).await;
    let client = UdpSocket::bind("127.0.0.1:0").await.expect("client bind");

    let safety = json_of(
        http.get(format!("{base}/api/safety"))
            .send()
            .await
            .expect("get safety"),
    )
    .await;
    assert_eq!(safety, json!({ "safeSearchEnabled": false }));

    // Disabled: Google forwards to the mock upstream unchanged.
    let plain = query(&client, listen, 1, "www.google.com.", RecordType::A).await;
    assert_eq!(plain.answers.len(), 1);
    assert_eq!(
        only_rdata(&plain),
        &RData::A(A(Ipv4Addr::new(203, 0, 113, 99)))
    );
    assert_eq!(question_name(&plain), "www.google.com");

    // Enable live.
    let enabled = json_of(
        http.put(format!("{base}/api/safety"))
            .json(&json!({ "safeSearchEnabled": true }))
            .send()
            .await
            .expect("put safety"),
    )
    .await;
    assert_eq!(enabled, json!({ "safeSearchEnabled": true }));

    let cases = [
        (
            "www.google.com",
            "forcesafesearch.google.com",
            "203.0.113.10",
        ),
        (
            "www.google.co.uk",
            "forcesafesearch.google.com",
            "203.0.113.10",
        ),
        ("www.bing.com", "strict.bing.com", "203.0.113.11"),
        ("youtube.com", "restrict.youtube.com", "203.0.113.12"),
        ("m.youtube.com", "restrict.youtube.com", "203.0.113.12"),
        ("duckduckgo.com", "safe.duckduckgo.com", "203.0.113.13"),
        ("yandex.ru", "family.yandex.com.tr", "203.0.113.14"),
        ("www.ecosia.org", "safe.ecosia.org", "203.0.113.15"),
        ("pixabay.com", "safe.pixabay.com", "203.0.113.16"),
    ];
    for (index, (name, target, ip)) in cases.into_iter().enumerate() {
        let id = 10 + index as u16;
        let message = query(&client, listen, id, &format!("{name}."), RecordType::A).await;
        assert_eq!(question_name(&message), name);
        assert_eq!(message.metadata.response_code, ResponseCode::NoError);
        assert!(message.metadata.authoritative);
        assert_eq!(message.answers.len(), 2, "{name}: {message:?}");
        match &message.answers[0].data {
            RData::CNAME(cname) => assert_eq!(
                cname.to_string().trim_end_matches('.'),
                target,
                "{name} cname target"
            ),
            other => panic!("{name}: expected CNAME first, got {other:?}"),
        }
        assert_eq!(
            message.answers[1].data,
            RData::A(A(ip.parse::<Ipv4Addr>().expect("ip"))),
            "{name} resolved target"
        );
    }

    let entry = wait_for_log_entry(&http, &base, "www.google.com", "safesearch").await;
    assert_eq!(entry["blocked"], false);
    assert_eq!(entry["category"], Value::Null);

    // Explicit user rewrite wins over Safe Search.
    let created = json_of(
        http.post(format!("{base}/api/rewrites"))
            .json(&json!({ "domain": "www.google.com", "answer": "10.9.9.9" }))
            .send()
            .await
            .expect("post rewrite"),
    )
    .await;
    assert_eq!(created["kind"], "A");
    let rewritten = query(&client, listen, 40, "www.google.com.", RecordType::A).await;
    assert_eq!(rewritten.answers.len(), 1);
    assert_eq!(
        only_rdata(&rewritten),
        &RData::A(A(Ipv4Addr::new(10, 9, 9, 9)))
    );

    // Disabling Safe Search restores plain upstream forwarding.
    let disabled = json_of(
        http.put(format!("{base}/api/safety"))
            .json(&json!({ "safeSearchEnabled": false }))
            .send()
            .await
            .expect("put safety"),
    )
    .await;
    assert_eq!(disabled, json!({ "safeSearchEnabled": false }));
    let bing = query(&client, listen, 41, "www.bing.com.", RecordType::A).await;
    assert_eq!(bing.answers.len(), 1);
    assert_eq!(
        only_rdata(&bing),
        &RData::A(A(Ipv4Addr::new(203, 0, 113, 98)))
    );

    // Verify the safe-search queries really reached the safe targets upstream,
    // not just the original service host.
    let names: Vec<String> = seen
        .lock()
        .expect("seen lock")
        .iter()
        .map(|(name, _)| name.clone())
        .collect();
    for target in [
        "forcesafesearch.google.com",
        "strict.bing.com",
        "restrict.youtube.com",
        "safe.duckduckgo.com",
        "family.yandex.com.tr",
        "safe.ecosia.org",
        "safe.pixabay.com",
    ] {
        assert!(
            names.iter().any(|name| name == target),
            "missing {target} in {names:?}"
        );
    }

    // Invalid update is rejected and leaves the setting unchanged.
    let invalid = http
        .put(format!("{base}/api/safety"))
        .json(&json!({ "safeSearchEnabled": "yes" }))
        .send()
        .await
        .expect("put invalid");
    assert_eq!(invalid.status(), reqwest::StatusCode::BAD_REQUEST);
    let still = json_of(
        http.get(format!("{base}/api/safety"))
            .send()
            .await
            .expect("get safety"),
    )
    .await;
    assert_eq!(still["safeSearchEnabled"], false);
}
