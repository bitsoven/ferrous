//! Phase 0 benchmark: round-trip time through the real listener, against a sink
//! upstream on loopback.
//!
//! This tracks regressions in our own forwarding path. It is *not* the comparison
//! against Pi-hole and AdGuard Home — that needs the target hardware and lives in
//! `bench/load.sh`, because comparing numbers earned on different machines is
//! meaningless.

use std::net::SocketAddr;
use std::time::Duration;

use criterion::{Criterion, criterion_group, criterion_main};
use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::RecordType;
use tokio::net::UdpSocket;
use tokio::runtime::Runtime;

const QUERY_NAME: &str = "example.com.";

/// A port the OS just handed out, released for the server to take. Racing another
/// process for it is possible but would fail loudly with a bind error.
fn free_port() -> SocketAddr {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("probe bind");
    socket.local_addr().expect("probe addr")
}

fn query_bytes() -> Vec<u8> {
    let mut message = Message::new(0x4242, MessageType::Query, OpCode::Query);
    message.add_query(Query::query(
        QUERY_NAME.parse().expect("valid name"),
        RecordType::A,
    ));
    message.to_vec().expect("query encodes")
}

/// Answers every query with one A record, over UDP only.
fn spawn_sink_upstream() -> SocketAddr {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("sink bind");
    let addr = socket.local_addr().expect("sink addr");
    socket.set_nonblocking(true).expect("nonblocking");

    std::thread::spawn(move || {
        let runtime = Runtime::new().expect("sink runtime");
        runtime.block_on(async move {
            let socket = UdpSocket::from_std(socket).expect("sink socket");
            let mut buffer = [0u8; 4096];
            loop {
                let Ok((read, peer)) = socket.recv_from(&mut buffer).await else {
                    continue;
                };
                let request = Message::from_vec(&buffer[..read]).expect("sink decodes query");
                let mut response = Message::response(request.metadata.id, request.metadata.op_code);
                response.metadata.recursion_available = true;
                response.metadata.response_code = ResponseCode::NoError;
                let bytes = response.to_vec().expect("sink encodes response");
                socket.send_to(&bytes, peer).await.expect("sink send");
            }
        });
    });

    addr
}

struct Harness {
    client: UdpSocket,
    query: Vec<u8>,
    _shutdown: tokio::sync::oneshot::Sender<()>,
}

async fn harness() -> Harness {
    let upstream = spawn_sink_upstream();
    let listen = free_port();

    let config = ferrous_core::Config {
        listen: vec![listen],
        upstream: vec![ferrous_core::Upstream::Udp(upstream)],
        ..ferrous_core::Config::default()
    };

    let (shutdown, wait) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let result = ferrous_core::serve(config, async {
            let _ = wait.await;
        })
        .await;
        assert!(result.is_ok(), "server failed: {result:?}");
    });

    let client = UdpSocket::bind("127.0.0.1:0").await.expect("client bind");
    client.connect(listen).await.expect("client connect");

    // A successful bind means nobody is listening yet; a failed one means the
    // server took the port, so timing can start.
    for _ in 0..50 {
        if UdpSocket::bind(listen).await.is_err() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    Harness {
        client,
        query: query_bytes(),
        _shutdown: shutdown,
    }
}

fn forward_roundtrip(c: &mut Criterion) {
    let runtime = Runtime::new().expect("criterion runtime");
    let harness = runtime.block_on(harness());

    let harness = &harness;

    c.bench_function("forward/udp_roundtrip", |b| {
        b.to_async(&runtime).iter(|| async move {
            let mut buffer = [0u8; 512];
            harness.client.send(&harness.query).await.expect("send");
            harness
                .client
                .recv(&mut buffer)
                .await
                .expect("recv from own server");
        });
    });
}

criterion_group!(benches, forward_roundtrip);
criterion_main!(benches);
