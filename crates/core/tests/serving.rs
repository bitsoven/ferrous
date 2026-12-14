//! End-to-end serving: malformed datagrams must not take the server down, and a
//! valid query must still be answered afterwards (RULES §3 and §10).

use std::net::SocketAddr;
use std::time::Duration;

use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::RecordType;
use tokio::net::UdpSocket;

/// A port the OS just handed out, released for the server to take.
fn free_port() -> SocketAddr {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("probe bind");
    socket.local_addr().expect("probe addr")
}

fn valid_query() -> Vec<u8> {
    let mut message = Message::new(0x77aa, MessageType::Query, OpCode::Query);
    message.add_query(Query::query(
        "example.com.".parse().expect("valid name"),
        RecordType::A,
    ));
    message.to_vec().expect("query encodes")
}

/// Upstream that echoes a NoError reply with the query's id, and ignores junk.
fn spawn_sink_upstream() -> SocketAddr {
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
                let mut response = Message::response(request.metadata.id, request.metadata.op_code);
                response.metadata.recursion_available = true;
                response.metadata.response_code = ResponseCode::NoError;
                let bytes = response.to_vec().expect("sink encodes");
                socket.send_to(&bytes, peer).await.expect("sink send");
            }
        });
    });

    addr
}

async fn start_server(upstream: SocketAddr) -> (SocketAddr, tokio::sync::oneshot::Sender<()>) {
    let listen = free_port();
    let config = ferrous_core::Config {
        listen: vec![listen],
        upstream: vec![upstream],
    };

    let (shutdown, wait) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let result = ferrous_core::serve(config, async {
            let _ = wait.await;
        })
        .await;
        assert!(result.is_ok(), "server failed: {result:?}");
    });

    // A failed probe bind means the server owns the port and is ready.
    for _ in 0..50 {
        if UdpSocket::bind(listen).await.is_err() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    (listen, shutdown)
}

/// Sends `payload` and returns the first reply carrying `expect_id`, ignoring
/// replies to other requests (the server legitimately answers some junk with
/// FORMERR).
async fn ask(client: &UdpSocket, payload: &[u8], listen: SocketAddr, expect_id: u16) -> Message {
    client.send_to(payload, listen).await.expect("send");

    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn malformed_input_does_not_take_the_server_down() {
    let upstream = spawn_sink_upstream();
    let (listen, _shutdown) = start_server(upstream).await;

    let client = UdpSocket::bind("127.0.0.1:0").await.expect("client bind");

    // Empty packet, random noise, a header claiming 65535 questions, and a
    // truncated header.
    let garbage: [&[u8]; 4] = [
        &[],
        &[0xde, 0xad, 0xbe, 0xef, 0x00, 0x11, 0x22],
        &[
            0x12, 0x34, 0x01, 0x00, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ],
        &[0x00, 0x01, 0x02],
    ];
    for payload in garbage {
        // Nothing is asserted about the reply: a drop and an error answer are both
        // acceptable, a panic or a dead listener is not.
        let _ = client.send_to(payload, listen).await;
    }

    let message = ask(&client, &valid_query(), listen, 0x77aa).await;

    assert_eq!(message.metadata.response_code, ResponseCode::NoError);
    assert!(!message.metadata.truncation);
}
