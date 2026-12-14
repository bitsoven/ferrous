//! Shared helpers for the core integration tests.
//! Not every test binary uses every helper, so allow dead code here.
#![allow(dead_code)]

use std::net::SocketAddr;
use std::time::Duration;

use ferrous_core::Config;
use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{RData, Record, RecordType};
use tokio::net::UdpSocket;

/// Address the fake upstream answers with, so tests can tell a forwarded
/// response apart from a synthesized block response.
pub const UPSTREAM_A: std::net::Ipv4Addr = std::net::Ipv4Addr::new(203, 0, 113, 5);

/// A port the OS just handed out, released for the server to take.
pub fn free_port() -> SocketAddr {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("probe bind");
    socket.local_addr().expect("probe addr")
}

pub fn query_bytes(id: u16, name: &str, qtype: RecordType) -> Vec<u8> {
    let mut message = Message::new(id, MessageType::Query, OpCode::Query);
    message.add_query(Query::query(name.parse().expect("valid name"), qtype));
    message.to_vec().expect("query encodes")
}

/// Upstream that answers A queries with `UPSTREAM_A` and ignores junk.
pub fn spawn_sink_upstream() -> SocketAddr {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("sink bind");
    let addr = socket.local_addr().expect("sink addr");
    socket.set_nonblocking(true).expect("nonblocking");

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
                let response = sink_reply(&request);
                socket.send_to(&response, peer).await.expect("sink send");
            }
        });
    });

    addr
}

fn sink_reply(request: &Message) -> Vec<u8> {
    let mut response = Message::response(request.metadata.id, request.metadata.op_code);
    response.metadata.recursion_available = true;
    response.metadata.response_code = ResponseCode::NoError;
    if let Some(query) = request.queries.first()
        && query.query_type() == RecordType::A
    {
        let record = Record::from_rdata(query.name().clone(), 60, RData::A(A(UPSTREAM_A)));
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
        upstream: vec![upstream],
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
