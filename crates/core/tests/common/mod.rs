//! Shared helpers for the core integration tests.
//! Not every test binary uses every helper, so allow dead code here.
#![allow(dead_code)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use ferrous_core::Config;
use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::{A, PTR};
use hickory_proto::rr::{RData, Record, RecordType};
use tokio::net::UdpSocket;

/// Address the fake upstream answers with, so tests can tell a forwarded
/// response apart from a synthesized block response.
pub const UPSTREAM_A: std::net::Ipv4Addr = std::net::Ipv4Addr::new(203, 0, 113, 5);

/// Picks a port that is free for both TCP and UDP on loopback. Ports come from
/// a pid-derived block below the OS ephemeral range so parallel test binaries
/// do not hand out the same port between probe and server bind, and client
/// sockets cannot be assigned our server ports.
pub fn free_port() -> SocketAddr {
    use std::sync::atomic::{AtomicU32, Ordering};

    static NEXT: AtomicU32 = AtomicU32::new(0);
    const START: u32 = 10_000;
    const BLOCKS: u32 = 200;
    const BLOCK_SIZE: u32 = 100;

    let base = START + (std::process::id() % BLOCKS) * BLOCK_SIZE;
    for _ in 0..BLOCK_SIZE {
        let offset = NEXT.fetch_add(1, Ordering::Relaxed) % BLOCK_SIZE;
        let port = (base + offset) as u16;
        let addr = SocketAddr::from(([127, 0, 0, 1], port));
        let udp = std::net::UdpSocket::bind(addr);
        let tcp = std::net::TcpListener::bind(addr);
        if udp.is_ok() && tcp.is_ok() {
            drop(udp);
            drop(tcp);
            return addr;
        }
    }
    let socket = std::net::TcpListener::bind("127.0.0.1:0").expect("probe bind");
    socket.local_addr().expect("probe addr")
}

/// A free TCP port, for the TLS/API listeners.
pub fn free_tcp_port() -> SocketAddr {
    free_port()
}

pub fn query_bytes(id: u16, name: &str, qtype: RecordType) -> Vec<u8> {
    let mut message = Message::new(id, MessageType::Query, OpCode::Query);
    message.add_query(Query::query(name.parse().expect("valid name"), qtype));
    message.to_vec().expect("query encodes")
}

/// Upstream that answers A queries with `UPSTREAM_A` and ignores junk.
pub fn spawn_sink_upstream() -> SocketAddr {
    spawn_counting_sink_upstream().0
}

/// Like [`spawn_sink_upstream`], also returning a counter of valid queries it
/// answered, so tests can assert that cache hits never reach the upstream.
pub fn spawn_counting_sink_upstream() -> (SocketAddr, Arc<AtomicUsize>) {
    spawn_counting_sink(60)
}

/// Counting sink with a configurable answer TTL.
pub fn spawn_counting_sink(ttl: u32) -> (SocketAddr, Arc<AtomicUsize>) {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("sink bind");
    let addr = socket.local_addr().expect("sink addr");
    socket.set_nonblocking(true).expect("nonblocking");
    let answered = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&answered);

    std::thread::spawn(move || {
        let runtime = tokio::runtime::Runtime::new().expect("sink runtime");
        runtime.block_on(async move {
            let socket = UdpSocket::from_std(socket).expect("sink socket");
            let mut buffer = [0u8; 4096];
            loop {
                let Ok((read, peer)) = socket.recv_from(&mut buffer).await else {
                    continue;
                };
                let Ok(request) = Message::from_vec(&buffer[..read]) else {
                    continue;
                };
                // Background device hostname lookups use PTR queries; they are
                // infrastructure, not the forwarded client queries tests count.
                let counted = request
                    .queries
                    .first()
                    .is_none_or(|query| query.query_type() != RecordType::PTR);
                if counted {
                    counter.fetch_add(1, Ordering::Relaxed);
                }
                let response = sink_reply(&request, ttl);
                socket.send_to(&response, peer).await.expect("sink send");
            }
        });
    });

    (addr, answered)
}

fn sink_reply(request: &Message, ttl: u32) -> Vec<u8> {
    let mut response = Message::response(request.metadata.id, request.metadata.op_code);
    for query in &request.queries {
        response.add_query(query.clone());
    }
    response.metadata.recursion_available = true;
    response.metadata.response_code = ResponseCode::NoError;
    if let Some(query) = request.queries.first()
        && query.query_type() == RecordType::A
    {
        let record = Record::from_rdata(query.name().clone(), ttl, RData::A(A(UPSTREAM_A)));
        response.add_answer(record);
    }
    if let Some(query) = request.queries.first()
        && query.query_type() == RecordType::PTR
        && query.name().to_ascii().ends_with(".in-addr.arpa.")
    {
        let target = "phone.lan.".parse().expect("valid PTR target");
        let record = Record::from_rdata(query.name().clone(), ttl, RData::PTR(PTR(target)));
        response.add_answer(record);
    }
    response.to_vec().expect("sink encodes")
}

pub async fn start_server(
    upstream: SocketAddr,
    extra: impl FnOnce(&mut Config),
) -> (SocketAddr, tokio::sync::oneshot::Sender<()>) {
    let listen = free_port();
    let mut config = Config {
        listen: vec![listen],
        upstream: vec![ferrous_core::Upstream::Udp(upstream)],
        ..Config::default()
    };
    extra(&mut config);

    let (shutdown, wait) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let result = ferrous_core::serve(config, async {
            let _ = wait.await;
        })
        .await;
        assert!(result.is_ok(), "server failed: {result:?}");
    });

    // A failed probe bind means the server owns the port and is ready.
    for _ in 0..100 {
        if UdpSocket::bind(listen).await.is_err() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    (listen, shutdown)
}

/// Sends `payload` and returns the first reply carrying `expect_id`.
pub async fn ask(
    client: &UdpSocket,
    payload: &[u8],
    listen: SocketAddr,
    expect_id: u16,
) -> Message {
    client.send_to(payload, listen).await.expect("send");

    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let mut buffer = [0u8; 512];

    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        let (read, _) = tokio::time::timeout(remaining, client.recv_from(&mut buffer))
            .await
            .expect("timed out waiting for a reply")
            .expect("recv failed");

        let message = Message::from_vec(&buffer[..read]).expect("reply decodes");
        if message.metadata.id == expect_id {
            return message;
        }
    }
}
