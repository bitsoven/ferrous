//! End to end: DNS rewrites through the running server and admin API.

mod common;
mod safety_support;

use std::net::{Ipv4Addr, Ipv6Addr};

use ferrous_core::config::ListSource;
use hickory_proto::op::ResponseCode;
use hickory_proto::rr::rdata::{A, AAAA};
use hickory_proto::rr::{RData, RecordType};
use serde_json::{Value, json};
use tokio::net::UdpSocket;

use safety_support::{
    json_of, only_rdata, query, question_name, rewrite_body, spawn_mock_upstream, temp_path,
    wait_for_api, wait_for_log_entry,
};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rewrites_apply_live_bypass_blocklists_and_log() {
    let db = temp_path("rewrites-state", "db");
    let qlog = temp_path("rewrites-queries", "db");
    let api_addr = common::free_tcp_port();
    let list = temp_path("rewrites-list", "txt")
        .to_string_lossy()
        .into_owned();
    std::fs::write(&list, "nas.home.lan\nx.home.lan\napp.lan\n").expect("write list");
    let (upstream, _seen) = spawn_mock_upstream();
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
    let client = UdpSocket::bind("127.0.0.1:0").await.expect("client bind");

    let empty = json_of(
        http.get(format!("{base}/api/rewrites"))
            .send()
            .await
            .expect("list"),
    )
    .await;
    assert_eq!(empty, json!([]));

    // Create A + AAAA on one domain, a wildcard A, a wildcard on a clean suffix,
    // a CNAME with resolution, and a CNAME whose target has no address.
    let created_a = json_of(
        http.post(format!("{base}/api/rewrites"))
            .json(&rewrite_body("NAS.Home.LAN.", "192.168.1.10", None))
            .send()
            .await
            .expect("post"),
    )
    .await;
    assert_eq!(created_a["domain"], "nas.home.lan");
    assert_eq!(created_a["kind"], "A");
    let a_id = created_a["id"].as_i64().expect("id");
    let aaaa = json_of(
        http.post(format!("{base}/api/rewrites"))
            .json(&rewrite_body("nas.home.lan", "fd00::1", Some("AAAA")))
            .send()
            .await
            .expect("post"),
    )
    .await;
    assert_eq!(aaaa["kind"], "AAAA");

    for (domain, answer, kind, expected) in [
        ("*.home.lan", "192.168.1.20", None, "A"),
        ("*.local.test", "192.168.1.30", None, "A"),
        ("app.lan", "Target.Home.LAN.", None, "CNAME"),
        ("noanswer.lan", "missing.home.lan", None, "CNAME"),
    ] {
        let response = http
            .post(format!("{base}/api/rewrites"))
            .json(&rewrite_body(domain, answer, kind))
            .send()
            .await
            .expect("post");
        let view = json_of(response).await;
        assert_eq!(view["kind"], expected, "{domain}");
    }

    // Exact A rewrite, authoritative NOERROR, TTL 60, bypassing the blocklist.
    let nas = query(&client, listen, 1, "nas.home.lan.", RecordType::A).await;
    assert_eq!(question_name(&nas), "nas.home.lan");
    assert_eq!(nas.metadata.response_code, ResponseCode::NoError);
    assert!(nas.metadata.authoritative);
    assert!(nas.metadata.recursion_available);
    assert_eq!(
        only_rdata(&nas),
        &RData::A(A(Ipv4Addr::new(192, 168, 1, 10)))
    );
    assert_eq!(nas.answers[0].ttl, 60);

    // Same domain AAAA rewrite works alongside A.
    let v6 = query(&client, listen, 2, "nas.home.lan.", RecordType::AAAA).await;
    match only_rdata(&v6) {
        RData::AAAA(AAAA(ip)) => {
            assert_eq!(*ip, "fd00::1".parse::<Ipv6Addr>().expect("v6"));
        }
        other => panic!("expected AAAA, got {other:?}"),
    }

    // Wildcard matches one and multiple subdomain labels, not the apex.
    let wild = query(&client, listen, 3, "x.home.lan.", RecordType::A).await;
    assert_eq!(
        only_rdata(&wild),
        &RData::A(A(Ipv4Addr::new(192, 168, 1, 20)))
    );
    let deep = query(&client, listen, 4, "a.b.home.lan.", RecordType::A).await;
    assert_eq!(
        only_rdata(&deep),
        &RData::A(A(Ipv4Addr::new(192, 168, 1, 20)))
    );
    let apex = query(&client, listen, 5, "home.lan.", RecordType::A).await;
    assert_eq!(only_rdata(&apex), &RData::A(A(common::UPSTREAM_A)));

    // An A-only rewrite does not synthesize AAAA; the query forwards normally.
    let mismatch = query(&client, listen, 6, "sub.local.test.", RecordType::AAAA).await;
    match only_rdata(&mismatch) {
        RData::AAAA(AAAA(ip)) => {
            assert_eq!(*ip, "2001:db8::5".parse::<Ipv6Addr>().expect("v6"));
        }
        other => panic!("expected forwarded AAAA, got {other:?}"),
    }

    // CNAME rewrite includes the resolved target A/AAAA records and keeps the
    // original question name.
    let cname = query(&client, listen, 7, "app.lan.", RecordType::A).await;
    assert_eq!(question_name(&cname), "app.lan");
    assert_eq!(cname.metadata.response_code, ResponseCode::NoError);
    assert!(cname.metadata.authoritative);
    assert_eq!(cname.answers.len(), 2, "cname + resolved a: {cname:?}");
    match &cname.answers[0].data {
        RData::CNAME(target) => assert_eq!(target.to_string(), "target.home.lan."),
        other => panic!("expected CNAME first, got {other:?}"),
    }
    assert_eq!(
        cname.answers[1].data,
        RData::A(A(Ipv4Addr::new(203, 0, 113, 20)))
    );
    assert_eq!(
        cname.answers[1].name.to_string().trim_end_matches('.'),
        "target.home.lan"
    );

    let cname6 = query(&client, listen, 8, "app.lan.", RecordType::AAAA).await;
    assert_eq!(cname6.answers.len(), 2, "cname + resolved aaaa: {cname6:?}");
    assert!(matches!(cname6.answers[0].data, RData::CNAME(_)));
    match &cname6.answers[1].data {
        RData::AAAA(AAAA(ip)) => {
            assert_eq!(*ip, "2001:db8::20".parse::<Ipv6Addr>().expect("v6"));
        }
        other => panic!("expected AAAA target, got {other:?}"),
    }

    let just_cname = query(&client, listen, 9, "app.lan.", RecordType::CNAME).await;
    assert_eq!(just_cname.answers.len(), 1);
    assert!(matches!(just_cname.answers[0].data, RData::CNAME(_)));

    // Target with no upstream address still answers with the CNAME alone.
    let no_answer = query(&client, listen, 10, "noanswer.lan.", RecordType::A).await;
    assert_eq!(no_answer.metadata.response_code, ResponseCode::NoError);
    assert_eq!(no_answer.answers.len(), 1);
    assert!(matches!(no_answer.answers[0].data, RData::CNAME(_)));

    // Query log records rewritten queries as not blocked with the rewrite reason.
    let entry = wait_for_log_entry(&http, &base, "app.lan", "rewrite").await;
    assert_eq!(entry["blocked"], false);
    assert_eq!(entry["category"], Value::Null);

    // Duplicate and invalid input are rejected.
    let duplicate = http
        .post(format!("{base}/api/rewrites"))
        .json(&rewrite_body("nas.home.lan", "192.168.1.11", Some("A")))
        .send()
        .await
        .expect("post");
    assert_eq!(duplicate.status(), reqwest::StatusCode::CONFLICT);
    let invalid = http
        .post(format!("{base}/api/rewrites"))
        .json(&rewrite_body("bad domain", "192.168.1.11", None))
        .send()
        .await
        .expect("post");
    assert_eq!(invalid.status(), reqwest::StatusCode::BAD_REQUEST);

    // PATCH applies live.
    let patched = json_of(
        http.patch(format!("{base}/api/rewrites/{a_id}"))
            .json(&json!({ "answer": "192.168.1.99" }))
            .send()
            .await
            .expect("patch"),
    )
    .await;
    assert_eq!(patched["kind"], "A");
    let updated = query(&client, listen, 11, "nas.home.lan.", RecordType::A).await;
    assert_eq!(
        only_rdata(&updated),
        &RData::A(A(Ipv4Addr::new(192, 168, 1, 99)))
    );

    // DELETE stops rewriting; the blocklist applies again for that name.
    let deleted = json_of(
        http.delete(format!("{base}/api/rewrites/{a_id}"))
            .send()
            .await
            .expect("delete"),
    )
    .await;
    assert_eq!(deleted, json!({ "ok": true }));
    let blocked = query(&client, listen, 12, "nas.home.lan.", RecordType::A).await;
    assert_eq!(only_rdata(&blocked), &RData::A(A(Ipv4Addr::UNSPECIFIED)));
    let missing = http
        .delete(format!("{base}/api/rewrites/999"))
        .send()
        .await
        .expect("delete");
    assert_eq!(missing.status(), reqwest::StatusCode::NOT_FOUND);
    let missing_patch = http
        .patch(format!("{base}/api/rewrites/999"))
        .json(&json!({ "domain": "x.lan" }))
        .send()
        .await
        .expect("patch");
    assert_eq!(missing_patch.status(), reqwest::StatusCode::NOT_FOUND);
}
