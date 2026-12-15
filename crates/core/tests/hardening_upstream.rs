//! Hardening: upstream response validation, malformed-query rejection, cache
//! key/EDNS hygiene and retryable-rcode failover through the live server.

mod common;
mod dns_common;

use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::rdata::opt::EdnsOption;
use hickory_proto::rr::{DNSClass, RData, Record, RecordType};
use serde_json::json;
use tokio::net::UdpSocket;

use dns_common::{Harness, answer_ip, dead_upstream, upstream_spec};

fn temp_path(tag: &str) -> PathBuf {
    let path =
        std::env::temp_dir().join(format!("ferrous-hardening-{tag}-{}.db", std::process::id()));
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

fn answer_address(request: &Message, ip: Ipv4Addr) -> Message {
    let mut response = reply_to(request);
    if let Some(query) = request.queries.first()
        && query.query_type() == RecordType::A
    {
        response.add_answer(Record::from_rdata(
            query.name().clone(),
            60,
            RData::A(A(ip)),
        ));
    }
    response
}

/// UDP upstream driven by a closure; the call index lets tests script replies.
fn spawn_udp_upstream<F>(responder: F) -> (SocketAddr, Arc<AtomicUsize>)
where
    F: Fn(&Message, usize) -> Message + Send + 'static,
{
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("mock bind");
    let addr = socket.local_addr().expect("mock addr");
    socket.set_nonblocking(true).expect("nonblocking");
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&hits);

    std::thread::spawn(move || {
        let runtime = tokio::runtime::Runtime::new().expect("mock runtime");
        runtime.block_on(async move {
            let socket = UdpSocket::from_std(socket).expect("mock socket");
            let mut buffer = [0u8; 4096];
            loop {
                let Ok((read, peer)) = socket.recv_from(&mut buffer).await else {
                    continue;
                };
                let Ok(request) = Message::from_vec(&buffer[..read]) else {
                    continue;
                };
                let call = counter.fetch_add(1, Ordering::Relaxed);
                let response = responder(&request, call);
                if let Ok(bytes) = response.to_vec() {
                    let _ = socket.send_to(&bytes, peer).await;
                }
            }
        });
    });

    (addr, hits)
}

fn query_with(id: u16, name: &str, qtype: RecordType, rd: bool, edns: Option<Edns>) -> Vec<u8> {
    let mut message = Message::new(id, MessageType::Query, OpCode::Query);
    message.metadata.recursion_desired = rd;
    message.add_query(Query::query(name.parse().expect("name"), qtype));
    message.edns = edns;
    message.to_vec().expect("query encodes")
}

fn cookie_edns(cookie: &[u8], max_payload: u16) -> Edns {
    let mut edns = Edns::new();
    edns.set_max_payload(max_payload);
    edns.options_mut()
        .insert(EdnsOption::Unknown(10, cookie.to_vec()));
    edns
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn malformed_queries_are_rejected_logged_and_not_forwarded() {
    let db = temp_path("malformed");
    let qlog = temp_path("malformed-log");
    let (upstream, hits) = spawn_udp_upstream(|req, _| answer_address(req, common::UPSTREAM_A));
    let harness = Harness::start(upstream, db, |config| {
        config.query_log = Some(qlog);
    })
    .await;
    let client = UdpSocket::bind("127.0.0.1:0").await.expect("client bind");

    let mut multi = Message::new(0x1111, MessageType::Query, OpCode::Query);
    multi.metadata.recursion_desired = true;
    multi.add_query(Query::query(
        "first.malformed.example.".parse().expect("name"),
        RecordType::A,
    ));
    multi.add_query(Query::query(
        "second.malformed.example.".parse().expect("name"),
        RecordType::A,
    ));
    let reply = common::ask(
        &client,
        &multi.to_vec().expect("multi encodes"),
        harness.listen,
        0x1111,
    )
    .await;
    assert_eq!(reply.metadata.response_code, ResponseCode::FormErr);

    let mut chaos = Message::new(0x2222, MessageType::Query, OpCode::Query);
    chaos.metadata.recursion_desired = true;
    let mut query = Query::query(
        "chaos.malformed.example.".parse().expect("name"),
        RecordType::TXT,
    );
    query.set_query_class(DNSClass::CH);
    chaos.add_query(query);
    let reply = common::ask(
        &client,
        &chaos.to_vec().expect("chaos encodes"),
        harness.listen,
        0x2222,
    )
    .await;
    assert_eq!(reply.metadata.response_code, ResponseCode::FormErr);

    assert_eq!(
        hits.load(Ordering::Relaxed),
        0,
        "malformed queries must not forward"
    );

    let first = harness
        .wait_log_entry(|entry| entry["name"] == "first.malformed.example")
        .await;
    assert_eq!(first["blocked"], true);
    assert_eq!(first["reason"], "malformed:query");
    assert_eq!(first["category"], "malformed");
    let chaos = harness
        .wait_log_entry(|entry| entry["name"] == "chaos.malformed.example")
        .await;
    assert_eq!(chaos["blocked"], true);
    assert_eq!(chaos["reason"], "malformed:query");
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn invalid_upstream_reply_is_rejected_and_never_cached() {
    let bad_ip = Ipv4Addr::new(203, 0, 113, 66);
    let (upstream, hits) = spawn_udp_upstream(move |req, call| {
        if call == 0 {
            let mut poisoned = answer_address(req, bad_ip);
            poisoned.queries[0].set_name("poison.example.".parse().expect("name"));
            poisoned
        } else {
            answer_address(req, common::UPSTREAM_A)
        }
    });
    let (listen, _shutdown) = common::start_server(upstream, |_| {}).await;
    let client = UdpSocket::bind("127.0.0.1:0").await.expect("client bind");

    let first = common::ask(
        &client,
        &common::query_bytes(0x1001, "victim.example.", RecordType::A),
        listen,
        0x1001,
    )
    .await;
    assert_eq!(first.metadata.response_code, ResponseCode::ServFail);
    assert!(first.answers.is_empty());
    assert_eq!(hits.load(Ordering::Relaxed), 1);

    // If the poisoned NoError reply had been accepted or cached, this would
    // return bad_ip without another upstream query.
    let second = common::ask(
        &client,
        &common::query_bytes(0x1002, "victim.example.", RecordType::A),
        listen,
        0x1002,
    )
    .await;
    assert_eq!(second.metadata.response_code, ResponseCode::NoError);
    assert_eq!(answer_ip(&second), Some(common::UPSTREAM_A));
    assert_eq!(hits.load(Ordering::Relaxed), 2);

    let third = common::ask(
        &client,
        &common::query_bytes(0x1003, "victim.example.", RecordType::A),
        listen,
        0x1003,
    )
    .await;
    assert_eq!(answer_ip(&third), Some(common::UPSTREAM_A));
    assert_eq!(
        hits.load(Ordering::Relaxed),
        2,
        "valid answer must be cached"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cache_keys_include_rd_and_edns_options_and_reply_strips_upstream_edns() {
    let (upstream, hits) = spawn_udp_upstream(|req, _| {
        let mut response = answer_address(req, common::UPSTREAM_A);
        let mut edns = Edns::new();
        edns.set_max_payload(4096);
        edns.options_mut()
            .insert(EdnsOption::Unknown(10, b"upstream-secret".to_vec()));
        edns.options_mut()
            .insert(EdnsOption::Unknown(65001, b"ecs-secret".to_vec()));
        response.edns = Some(edns);
        response
    });
    let (listen, _shutdown) = common::start_server(upstream, |_| {}).await;
    let client = UdpSocket::bind("127.0.0.1:0").await.expect("client bind");
    let name = "hygiene.example.";

    let rd0 = query_with(1, name, RecordType::A, false, None);
    let response = common::ask(&client, &rd0, listen, 1).await;
    assert!(
        response.edns.is_none(),
        "no EDNS request means no OPT reply"
    );
    assert_eq!(hits.load(Ordering::Relaxed), 1);

    let rd1 = query_with(2, name, RecordType::A, true, None);
    let response = common::ask(&client, &rd1, listen, 2).await;
    assert!(response.edns.is_none());
    assert_eq!(
        hits.load(Ordering::Relaxed),
        2,
        "RD=0 answer must not serve RD=1"
    );

    let response = common::ask(
        &client,
        &query_with(3, name, RecordType::A, true, None),
        listen,
        3,
    )
    .await;
    assert_eq!(response.metadata.id, 3);
    assert_eq!(hits.load(Ordering::Relaxed), 2, "RD=1 repeat is cached");

    let client_a = query_with(
        4,
        name,
        RecordType::A,
        true,
        Some(cookie_edns(b"cookie-a", 1232)),
    );
    let response = common::ask(&client, &client_a, listen, 4).await;
    let edns = response
        .edns
        .as_ref()
        .expect("client sent EDNS so reply has OPT");
    assert_eq!(edns.max_payload(), 1232);
    assert!(
        edns.options().options.is_empty(),
        "upstream options must not replay to client A"
    );
    assert_eq!(
        hits.load(Ordering::Relaxed),
        3,
        "cookie A is a distinct cache key"
    );

    let client_b_edns = query_with(
        5,
        name,
        RecordType::A,
        true,
        Some(cookie_edns(b"cookie-b", 1232)),
    );
    let response = common::ask(&client, &client_b_edns, listen, 5).await;
    let edns = response.edns.as_ref().expect("OPT");
    assert!(edns.options().options.is_empty());
    assert_eq!(edns.max_payload(), 1232);
    assert_eq!(
        hits.load(Ordering::Relaxed),
        4,
        "different cookies must not share cached answers"
    );

    let client_a_again = query_with(
        6,
        name,
        RecordType::A,
        true,
        Some(cookie_edns(b"cookie-a", 1232)),
    );
    let response = common::ask(&client, &client_a_again, listen, 6).await;
    assert_eq!(response.metadata.id, 6);
    assert_eq!(
        hits.load(Ordering::Relaxed),
        4,
        "same cookie reuses its cache entry"
    );
    assert!(
        response
            .edns
            .as_ref()
            .expect("OPT")
            .options()
            .options
            .is_empty()
    );

    // Client B sends no EDNS: it must miss the cookie-A entry and get no OPT.
    let client_b = query_with(7, name, RecordType::A, true, None);
    let response = common::ask(&client, &client_b, listen, 7).await;
    assert!(response.edns.is_none(), "client B must not receive A's OPT");
    assert_eq!(
        hits.load(Ordering::Relaxed),
        4,
        "client B shares only the no-EDNS entry, not A's cookie entry"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn servfail_refused_and_parallel_races_fail_over() {
    let db = temp_path("failover");
    let (servfail, servfail_hits) = spawn_udp_upstream(|req, _| {
        let mut response = reply_to(req);
        response.metadata.response_code = ResponseCode::ServFail;
        response
    });
    let (refused, refused_hits) = spawn_udp_upstream(|req, _| {
        let mut response = reply_to(req);
        response.metadata.response_code = ResponseCode::Refused;
        response
    });
    let (healthy, healthy_hits) =
        spawn_udp_upstream(|req, _| answer_address(req, Ipv4Addr::new(203, 0, 113, 21)));
    let (slow_healthy, slow_hits) = spawn_udp_upstream(|req, _| {
        std::thread::sleep(Duration::from_millis(200));
        answer_address(req, Ipv4Addr::new(203, 0, 113, 22))
    });
    let harness = Harness::start(dead_upstream(), db, |_| {}).await;
    let saved = harness
        .update_dns(|v| {
            v["upstreams"] = json!([upstream_spec(servfail)]);
            v["fallbackUpstreams"] = json!([upstream_spec(healthy)]);
            v["loadBalance"] = json!("sequential");
        })
        .await;
    assert_eq!(saved["loadBalance"], "sequential");

    let answer = harness.query_a(1, "servfail-fallback.example.").await;
    assert_eq!(answer_ip(&answer), Some(Ipv4Addr::new(203, 0, 113, 21)));
    assert_eq!(servfail_hits.load(Ordering::Relaxed), 1);
    assert_eq!(healthy_hits.load(Ordering::Relaxed), 1);

    harness
        .update_dns(|v| {
            v["upstreams"] = json!([upstream_spec(refused)]);
        })
        .await;
    let answer = harness.query_a(2, "refused-fallback.example.").await;
    assert_eq!(answer_ip(&answer), Some(Ipv4Addr::new(203, 0, 113, 21)));
    assert_eq!(refused_hits.load(Ordering::Relaxed), 1);
    assert_eq!(healthy_hits.load(Ordering::Relaxed), 2);

    // All entries returning retryable rcodes becomes a clean SERVFAIL.
    harness
        .update_dns(|v| {
            v["upstreams"] = json!([upstream_spec(servfail), upstream_spec(refused)]);
            v["fallbackUpstreams"] = json!([]);
        })
        .await;
    let failed = harness.query_a(3, "all-failed.example.").await;
    assert_eq!(failed.metadata.response_code, ResponseCode::ServFail);
    assert!(failed.answers.is_empty());

    // Parallel keeps racing past a fast SERVFAIL until the healthy answer.
    harness
        .update_dns(|v| {
            v["upstreams"] = json!([upstream_spec(servfail), upstream_spec(slow_healthy)]);
            v["loadBalance"] = json!("parallel");
        })
        .await;
    let before_slow = slow_hits.load(Ordering::Relaxed);
    let started = Instant::now();
    let raced = harness.query_a(4, "parallel-servfail.example.").await;
    let elapsed = started.elapsed();
    assert_eq!(answer_ip(&raced), Some(Ipv4Addr::new(203, 0, 113, 22)));
    assert!(
        elapsed < Duration::from_millis(1500),
        "parallel did not finish promptly: {elapsed:?}"
    );
    assert_eq!(slow_hits.load(Ordering::Relaxed), before_slow + 1);
    harness.stop().await;
}
