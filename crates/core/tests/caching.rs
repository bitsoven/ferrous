//! Phase 2 response cache, exercised through the real listener: repeats must
//! not reach the upstream, ids must be rewritten, TTLs must count down and
//! expiry must fall through, and capacity 0 must disable it.

mod common;

use std::net::SocketAddr;
use std::time::Duration;

use hickory_proto::op::{Message, ResponseCode};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{RData, RecordType};
use tokio::net::UdpSocket;

async fn query(
    client: &UdpSocket,
    listen: SocketAddr,
    id: u16,
    name: &str,
    qtype: RecordType,
) -> Message {
    let payload = common::query_bytes(id, name, qtype);
    common::ask(client, &payload, listen, id).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn repeated_queries_are_served_from_cache() {
    let (upstream, hits) = common::spawn_counting_sink_upstream();
    let (listen, _shutdown) = common::start_server(upstream, |_| {}).await;
    let client = UdpSocket::bind("127.0.0.1:0").await.expect("client bind");

    let first = query(&client, listen, 1, "cdn.example.com.", RecordType::A).await;
    assert_eq!(first.metadata.response_code, ResponseCode::NoError);
    assert_eq!(&first.answers[0].data, &RData::A(A(common::UPSTREAM_A)));
    assert_eq!(hits.load(std::sync::atomic::Ordering::Relaxed), 1);

    let second = query(&client, listen, 0xbeef, "CDN.example.com.", RecordType::A).await;
    assert_eq!(second.metadata.id, 0xbeef, "cached id must be rewritten");
    assert_eq!(&second.answers[0].data, &RData::A(A(common::UPSTREAM_A)));
    assert!(second.answers[0].ttl <= 60);
    assert_eq!(
        hits.load(std::sync::atomic::Ordering::Relaxed),
        1,
        "cache hit must not query the upstream"
    );

    // A different type is a different key.
    let aaaa = query(&client, listen, 3, "cdn.example.com.", RecordType::AAAA).await;
    assert!(aaaa.answers.is_empty());
    assert_eq!(hits.load(std::sync::atomic::Ordering::Relaxed), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expired_entries_are_refetched() {
    let (upstream, hits) = common::spawn_counting_sink(1);
    let (listen, _shutdown) = common::start_server(upstream, |_| {}).await;
    let client = UdpSocket::bind("127.0.0.1:0").await.expect("client bind");

    let _ = query(&client, listen, 1, "short.example.com.", RecordType::A).await;
    assert_eq!(hits.load(std::sync::atomic::Ordering::Relaxed), 1);

    tokio::time::sleep(Duration::from_millis(1300)).await;
    let _ = query(&client, listen, 2, "short.example.com.", RecordType::A).await;
    assert_eq!(
        hits.load(std::sync::atomic::Ordering::Relaxed),
        2,
        "expired entry must be fetched again"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn zero_capacity_disables_caching() {
    let (upstream, hits) = common::spawn_counting_sink_upstream();
    let (listen, _shutdown) =
        common::start_server(upstream, |config| config.cache_capacity = 0).await;
    let client = UdpSocket::bind("127.0.0.1:0").await.expect("client bind");

    let _ = query(&client, listen, 1, "nocache.example.com.", RecordType::A).await;
    let _ = query(&client, listen, 2, "nocache.example.com.", RecordType::A).await;
    assert_eq!(hits.load(std::sync::atomic::Ordering::Relaxed), 2);
}
