//! End-to-end serving: malformed datagrams must not take the server down, and a
//! valid query must still be answered afterwards (RULES §3 and §10).

mod common;

use hickory_proto::op::ResponseCode;
use hickory_proto::rr::RecordType;
use tokio::net::UdpSocket;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn malformed_input_does_not_take_the_server_down() {
    let upstream = common::spawn_sink_upstream();
    let (listen, _shutdown) = common::start_server(upstream, |_| {}).await;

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

    let payload = common::query_bytes(0x77aa, "example.com.", RecordType::A);
    let message = common::ask(&client, &payload, listen, 0x77aa).await;

    assert_eq!(message.metadata.response_code, ResponseCode::NoError);
    assert!(!message.metadata.truncation);
    assert_eq!(message.answers.len(), 1, "forwarded answer is relayed");
}
