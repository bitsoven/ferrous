//! Hardening: IPv6-disabled suppression before rewrites/Safe Search and
//! rebinding protection on synthesized, alias and authority/additional answers.

mod common;
mod dns_common;

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use hickory_proto::op::{Message, ResponseCode};
use hickory_proto::rr::rdata::{A, AAAA};
use hickory_proto::rr::{RData, Record, RecordType};
use serde_json::{Value, json};
use tokio::net::UdpSocket;

use dns_common::{Harness, answer_ip, spawn_mock_upstream};

fn temp_path(tag: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "ferrous-hardening-policy-{tag}-{}.db",
        std::process::id()
    ));
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
    }
    path
}

fn reply_to(request: &Message) -> Message {
    let mut response = Message::response(request.metadata.id, request.metadata.op_code);
    response.metadata.recursion_available = true;
    response.metadata.response_code = ResponseCode::NoError;
    for query in &request.queries {
        response.add_query(query.clone());
    }
    response
}

/// Upstream that answers with private targets and puts private A records in
/// authority/additional sections for specific names.
fn spawn_policy_upstream() -> (SocketAddr, Arc<AtomicUsize>) {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("policy bind");
    let addr = socket.local_addr().expect("policy addr");
    socket.set_nonblocking(true).expect("nonblocking");
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&hits);

    std::thread::spawn(move || {
        let runtime = tokio::runtime::Runtime::new().expect("policy runtime");
        runtime.block_on(async move {
            let socket = UdpSocket::from_std(socket).expect("policy socket");
            let mut buffer = [0u8; 4096];
            loop {
                let Ok((read, peer)) = socket.recv_from(&mut buffer).await else {
                    continue;
                };
                let Ok(request) = Message::from_vec(&buffer[..read]) else {
                    continue;
                };
                counter.fetch_add(1, Ordering::Relaxed);
                let mut response = reply_to(&request);
                if let Some(query) = request.queries.first() {
                    let name = query
                        .name()
                        .to_string()
                        .trim_end_matches('.')
                        .to_ascii_lowercase();
                    match name.as_str() {
                        "target.home.lan" => {
                            response.add_answer(Record::from_rdata(
                                query.name().clone(),
                                60,
                                RData::A(A(Ipv4Addr::new(192, 168, 1, 5))),
                            ));
                        }
                        "forcesafesearch.google.com" => {
                            response.add_answer(Record::from_rdata(
                                query.name().clone(),
                                60,
                                RData::A(A(Ipv4Addr::new(192, 168, 1, 6))),
                            ));
                        }
                        "authority.example" => {
                            response.add_answer(Record::from_rdata(
                                query.name().clone(),
                                60,
                                RData::A(A(Ipv4Addr::new(203, 0, 113, 5))),
                            ));
                            response.add_authority(Record::from_rdata(
                                "ns.authority.example.".parse().expect("name"),
                                60,
                                RData::A(A(Ipv4Addr::new(10, 0, 0, 1))),
                            ));
                        }
                        "additional.example" => {
                            response.add_answer(Record::from_rdata(
                                query.name().clone(),
                                60,
                                RData::A(A(Ipv4Addr::new(203, 0, 113, 5))),
                            ));
                            response.add_additional(Record::from_rdata(
                                "ns.additional.example.".parse().expect("name"),
                                60,
                                RData::A(A(Ipv4Addr::new(10, 0, 0, 2))),
                            ));
                        }
                        _ => {
                            response.add_answer(Record::from_rdata(
                                query.name().clone(),
                                60,
                                RData::A(A(Ipv4Addr::new(203, 0, 113, 5))),
                            ));
                        }
                    }
                }
                if let Ok(bytes) = response.to_vec() {
                    let _ = socket.send_to(&bytes, peer).await;
                }
            }
        });
    });

    (addr, hits)
}

async fn put_json(http: &reqwest::Client, url: String, body: Value) -> Value {
    let response = http.put(url).json(&body).send().await.expect("PUT");
    let status = response.status();
    let text = response.text().await.expect("body");
    assert!(status.is_success(), "PUT failed {status}: {text}");
    serde_json::from_str(&text).expect("json")
}

async fn post_rewrite(http: &reqwest::Client, base: &str, domain: &str, answer: &str, kind: &str) {
    let response = http
        .post(format!("{base}/api/rewrites"))
        .json(&json!({ "domain": domain, "answer": answer, "kind": kind }))
        .send()
        .await
        .expect("POST rewrite");
    let status = response.status();
    let text = response.text().await.expect("body");
    assert!(status.is_success(), "rewrite failed {status}: {text}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ipv6_disabled_suppresses_rewrite_and_safe_search_aaaa() {
    let db = temp_path("ipv6");
    let (upstream, hits) = spawn_mock_upstream(Ipv4Addr::new(203, 0, 113, 31), 60);
    let harness = Harness::start(upstream, db, |_| {}).await;
    post_rewrite(&harness.http, &harness.base, "v6.lan", "fd00::1", "AAAA").await;
    put_json(
        &harness.http,
        format!("{}/api/safety", harness.base),
        json!({ "safeSearchEnabled": true }),
    )
    .await;
    harness.update_dns(|v| v["enableIpv6"] = json!(false)).await;

    let before = hits.load(Ordering::Relaxed);
    let rewritten = harness.query(1, "v6.lan.", RecordType::AAAA).await;
    assert_eq!(rewritten.metadata.response_code, ResponseCode::NoError);
    assert!(
        rewritten.answers.is_empty(),
        "AAAA rewrite must be NODATA when IPv6 is disabled"
    );
    let safe = harness.query(2, "www.google.com.", RecordType::AAAA).await;
    assert_eq!(safe.metadata.response_code, ResponseCode::NoError);
    assert!(
        safe.answers.is_empty(),
        "Safe Search AAAA must be NODATA when IPv6 is disabled"
    );
    assert_eq!(
        hits.load(Ordering::Relaxed),
        before,
        "disabled AAAA must not resolve alias targets upstream"
    );
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rebinding_blocks_rewrites_aliases_and_all_answer_sections() {
    let db = temp_path("rebind");
    let qlog = temp_path("rebind-log");
    let (upstream, _hits) = spawn_policy_upstream();
    let harness = Harness::start(upstream, db, |config| {
        config.query_log = Some(qlog);
    })
    .await;
    harness
        .update_dns(|v| {
            v["rebindingProtection"] = json!({ "enabled": true, "allowedDomains": [] });
        })
        .await;
    post_rewrite(
        &harness.http,
        &harness.base,
        "nas.home.lan",
        "192.168.1.10",
        "A",
    )
    .await;
    post_rewrite(
        &harness.http,
        &harness.base,
        "v6.home.lan",
        "fd00::1",
        "AAAA",
    )
    .await;
    post_rewrite(
        &harness.http,
        &harness.base,
        "alias.home.lan",
        "target.home.lan",
        "CNAME",
    )
    .await;

    let answer = harness.query_a(1, "nas.home.lan.").await;
    assert_eq!(answer.metadata.response_code, ResponseCode::Refused);
    assert!(answer.answers.is_empty());
    let entry = harness
        .wait_log_entry(|entry| entry["name"] == "nas.home.lan")
        .await;
    assert_eq!(entry["blocked"], true);
    assert_eq!(entry["reason"], "rebinding:private");
    assert_eq!(entry["category"], "rebinding");

    let v6 = harness.query(2, "v6.home.lan.", RecordType::AAAA).await;
    assert_eq!(v6.metadata.response_code, ResponseCode::Refused);
    assert!(v6.answers.is_empty());

    let alias = harness.query_a(3, "alias.home.lan.").await;
    assert_eq!(
        alias.metadata.response_code,
        ResponseCode::Refused,
        "private alias target must be refused with the CNAME"
    );
    assert!(alias.answers.is_empty());

    // Allowlisting the domain and alias target permits private answers.
    harness
        .update_dns(|v| {
            v["rebindingProtection"] = json!({
                "enabled": true,
                "allowedDomains": ["nas.home.lan", "v6.home.lan", "target.home.lan"]
            });
        })
        .await;
    let allowed = harness.query_a(4, "nas.home.lan.").await;
    assert_eq!(answer_ip(&allowed), Some(Ipv4Addr::new(192, 168, 1, 10)));
    let allowed_v6 = harness.query(5, "v6.home.lan.", RecordType::AAAA).await;
    match allowed_v6.answers.first().map(|record| &record.data) {
        Some(RData::AAAA(AAAA(ip))) => {
            assert_eq!(*ip, "fd00::1".parse::<Ipv6Addr>().expect("v6"));
        }
        other => panic!("expected AAAA rewrite, got {other:?}"),
    }
    let allowed_alias = harness.query_a(6, "alias.home.lan.").await;
    assert_eq!(allowed_alias.metadata.response_code, ResponseCode::NoError);
    assert_eq!(allowed_alias.answers.len(), 2, "{allowed_alias:?}");
    assert!(matches!(
        allowed_alias.answers[1].data,
        RData::A(A(ip)) if ip == Ipv4Addr::new(192, 168, 1, 5)
    ));

    // Authority and additional sections are inspected too.
    harness
        .update_dns(|v| {
            v["rebindingProtection"] = json!({ "enabled": true, "allowedDomains": [] });
        })
        .await;
    let authority = harness.query_a(7, "authority.example.").await;
    assert_eq!(authority.metadata.response_code, ResponseCode::Refused);
    assert!(authority.answers.is_empty());
    let additional = harness.query_a(8, "additional.example.").await;
    assert_eq!(additional.metadata.response_code, ResponseCode::Refused);
    assert!(additional.answers.is_empty());
    let public = harness.query_a(9, "public.example.").await;
    assert_eq!(public.metadata.response_code, ResponseCode::NoError);
    assert_eq!(answer_ip(&public), Some(Ipv4Addr::new(203, 0, 113, 5)));

    // Safe Search alias targets are checked as well.
    put_json(
        &harness.http,
        format!("{}/api/safety", harness.base),
        json!({ "safeSearchEnabled": true }),
    )
    .await;
    let safe = harness.query_a(10, "www.google.com.").await;
    assert_eq!(safe.metadata.response_code, ResponseCode::Refused);
    assert!(safe.answers.is_empty());
    harness.stop().await;
}
