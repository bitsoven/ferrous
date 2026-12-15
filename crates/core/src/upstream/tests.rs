//! Tests for the upstream exchange module.

use super::*;

use hickory_proto::op::{Query, ResponseCode};
use hickory_proto::rr::rdata::TXT;
use hickory_proto::rr::{RData, Record, RecordType};
use tokio::net::TcpListener;

fn query_bytes() -> Vec<u8> {
    let mut message = Message::new(0x1234, MessageType::Query, OpCode::Query);
    message.add_query(Query::query(
        "example.com.".parse().expect("valid name"),
        RecordType::A,
    ));
    message.to_vec().expect("test query encodes")
}

fn expected(query: &[u8]) -> ExpectedQuery {
    ExpectedQuery::from_message(&Message::from_vec(query).expect("test query decodes"))
}

fn reply_to(query: &[u8], truncated: bool) -> Vec<u8> {
    let request = Message::from_vec(query).expect("test query decodes");
    let mut response = Message::response(request.metadata.id, request.metadata.op_code);
    for query in &request.queries {
        response.add_query(query.clone());
    }
    response.metadata.recursion_available = true;
    response.metadata.response_code = ResponseCode::NoError;
    response.metadata.truncation = truncated;
    response.to_vec().expect("test response encodes")
}

/// Upstream that serves UDP and TCP on the same port. `truncating` makes the
/// UDP side answer with the TC bit set, forcing the client to TCP.
async fn spawn_upstream(truncating: bool) -> SocketAddr {
    let udp = UdpSocket::bind("127.0.0.1:0").await.expect("bind udp");
    let addr = udp.local_addr().expect("local addr");
    // Same port, different protocol: allowed, and it is what real upstreams do.
    let tcp = TcpListener::bind(addr).await.expect("bind tcp");

    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        while let Ok((read, peer)) = udp.recv_from(&mut buffer).await {
            let reply = reply_to(&buffer[..read], truncating);
            let _ = udp.send_to(&reply, peer).await;
        }
    });

    tokio::spawn(async move {
        while let Ok((mut stream, _)) = tcp.accept().await {
            let mut len = [0u8; 2];
            if stream.read_exact(&mut len).await.is_err() {
                continue;
            }
            let mut query = vec![0u8; usize::from(u16::from_be_bytes(len))];
            if stream.read_exact(&mut query).await.is_err() {
                continue;
            }
            let reply = reply_to(&query, false);
            let mut framed = Vec::with_capacity(reply.len() + 2);
            framed.extend_from_slice(&(reply.len() as u16).to_be_bytes());
            framed.extend_from_slice(&reply);
            let _ = stream.write_all(&framed).await;
        }
    });

    addr
}

#[tokio::test]
async fn forwards_over_udp() {
    let upstream = spawn_upstream(false).await;
    let query = query_bytes();
    let message = exchange(upstream, &query, &expected(&query))
        .await
        .expect("exchange");

    assert_eq!(message.metadata.id, 0x1234);
    assert_eq!(message.metadata.response_code, ResponseCode::NoError);
    assert!(!message.metadata.truncation);
}

#[tokio::test]
async fn retries_over_tcp_when_udp_answer_is_truncated() {
    let upstream = spawn_upstream(true).await;
    let query = query_bytes();
    let message = exchange(upstream, &query, &expected(&query))
        .await
        .expect("exchange");

    assert!(!message.metadata.truncation, "tcp answer must be complete");
    assert_eq!(message.metadata.response_code, ResponseCode::NoError);
}

#[tokio::test]
async fn reports_timeout_when_upstream_is_silent() {
    // Bind then drop: the port stays unbound, so nothing answers.
    let dead = {
        let socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
        socket.local_addr().expect("addr")
    };

    let query = query_bytes();
    let err = exchange(dead, &query, &expected(&query))
        .await
        .expect_err("no reply");
    assert!(
        matches!(err, Error::UpstreamTimeout { .. } | Error::Io(_)),
        "unexpected error: {err}"
    );
}

#[test]
fn validation_rejects_wrong_id_type_opcode_and_question() {
    let query = query_bytes();
    let expected = expected(&query);
    let valid = Message::from_vec(&reply_to(&query, false)).expect("decodes");
    assert!(validate_response(&expected, &valid).is_ok());

    let mut wrong_id = valid.clone();
    wrong_id.metadata.id += 1;
    assert_eq!(
        validate_response(&expected, &wrong_id),
        Err("response id does not match query")
    );

    let mut query_bit = valid.clone();
    query_bit.metadata.message_type = MessageType::Query;
    assert_eq!(
        validate_response(&expected, &query_bit),
        Err("response has wrong message type")
    );

    let mut wrong_opcode = valid.clone();
    wrong_opcode.metadata.op_code = OpCode::Update;
    assert_eq!(
        validate_response(&expected, &wrong_opcode),
        Err("response opcode does not match query")
    );

    let mut missing_question = valid.clone();
    missing_question.queries.clear();
    assert_eq!(
        validate_response(&expected, &missing_question),
        Err("response question section does not match query")
    );

    let mut wrong_question = valid.clone();
    wrong_question.queries[0].set_name("other.example.".parse().expect("name"));
    assert_eq!(
        validate_response(&expected, &wrong_question),
        Err("response question section does not match query")
    );

    let mut wrong_type = valid.clone();
    wrong_type.queries[0].set_query_type(RecordType::AAAA);
    assert_eq!(
        validate_response(&expected, &wrong_type),
        Err("response question section does not match query")
    );

    // Case and trailing root differences are accepted.
    let mut different_case = valid.clone();
    different_case.queries[0].set_name("EXAMPLE.COM".parse().expect("name"));
    assert!(validate_response(&expected, &different_case).is_ok());
}

#[tokio::test]
async fn ignores_spoofed_udp_datagram_until_valid_reply() {
    let udp = UdpSocket::bind("127.0.0.1:0").await.expect("bind udp");
    let addr = udp.local_addr().expect("local addr");
    tokio::spawn(async move {
        let mut buffer = [0u8; 4096];
        let Ok((read, peer)) = udp.recv_from(&mut buffer).await else {
            return;
        };
        let query = &buffer[..read];
        let mut spoofed = Message::from_vec(&reply_to(query, false)).expect("decode");
        spoofed.metadata.id = spoofed.metadata.id.wrapping_add(1);
        spoofed.queries[0].set_name("evil.example.".parse().expect("name"));
        let spoofed = spoofed.to_vec().expect("encode");
        let valid = reply_to(query, false);
        let _ = udp.send_to(&spoofed, peer).await;
        let _ = udp.send_to(b"not dns", peer).await;
        let _ = udp.send_to(&valid, peer).await;
    });

    let query = query_bytes();
    let message = exchange(addr, &query, &expected(&query))
        .await
        .expect("valid reply");

    assert_eq!(message.metadata.id, 0x1234);
    assert_eq!(message.queries[0].name().to_string(), "example.com.");
}

fn large_reply_to(query: &[u8], truncated: bool) -> Vec<u8> {
    let request = Message::from_vec(query).expect("test query decodes");
    let mut response = Message::response(request.metadata.id, request.metadata.op_code);
    for query in &request.queries {
        response.add_query(query.clone());
    }
    response.metadata.recursion_available = true;
    response.metadata.response_code = ResponseCode::NoError;
    response.metadata.truncation = truncated;
    if !truncated {
        let name = request.queries[0].name().clone();
        for _ in 0..100 {
            let txt = TXT::try_new(std::iter::once(vec![b'x'; 40])).expect("valid txt");
            response.add_answer(Record::from_rdata(name.clone(), 60, RData::TXT(txt)));
        }
    }
    let bytes = response.to_vec().expect("test response encodes");
    if !truncated {
        assert!(bytes.len() > 4096, "test answer must exceed 4096 bytes");
    }
    bytes
}

#[tokio::test]
async fn decodes_udp_answer_larger_than_4096() {
    let udp = UdpSocket::bind("127.0.0.1:0").await.expect("bind udp");
    let addr = udp.local_addr().expect("local addr");
    tokio::spawn(async move {
        let mut buffer = [0u8; 4096];
        let Ok((read, peer)) = udp.recv_from(&mut buffer).await else {
            return;
        };
        let reply = large_reply_to(&buffer[..read], false);
        let _ = udp.send_to(&reply, peer).await;
    });

    let query = query_bytes();
    let message = exchange(addr, &query, &expected(&query))
        .await
        .expect("large udp answer");
    assert_eq!(message.answers.len(), 100);
}

#[tokio::test]
async fn retries_large_answer_over_tcp_when_truncated() {
    let udp = UdpSocket::bind("127.0.0.1:0").await.expect("bind udp");
    let addr = udp.local_addr().expect("local addr");
    let tcp = TcpListener::bind(addr).await.expect("bind tcp");
    tokio::spawn(async move {
        let mut buffer = [0u8; 4096];
        let Ok((read, peer)) = udp.recv_from(&mut buffer).await else {
            return;
        };
        let reply = large_reply_to(&buffer[..read], true);
        let _ = udp.send_to(&reply, peer).await;
    });
    tokio::spawn(async move {
        let Ok((mut stream, _)) = tcp.accept().await else {
            return;
        };
        let mut len = [0u8; 2];
        if stream.read_exact(&mut len).await.is_err() {
            return;
        }
        let mut query = vec![0u8; usize::from(u16::from_be_bytes(len))];
        if stream.read_exact(&mut query).await.is_err() {
            return;
        }
        let reply = large_reply_to(&query, false);
        let mut framed = Vec::with_capacity(reply.len() + 2);
        framed.extend_from_slice(&(reply.len() as u16).to_be_bytes());
        framed.extend_from_slice(&reply);
        let _ = stream.write_all(&framed).await;
    });

    let query = query_bytes();
    let message = exchange(addr, &query, &expected(&query))
        .await
        .expect("large tcp answer");
    assert!(!message.metadata.truncation);
    assert_eq!(message.answers.len(), 100);
}

#[tokio::test]
async fn retries_over_tcp_when_udp_answer_does_not_decode() {
    let udp = UdpSocket::bind("127.0.0.1:0").await.expect("bind udp");
    let addr = udp.local_addr().expect("local addr");
    let tcp = TcpListener::bind(addr).await.expect("bind tcp");
    tokio::spawn(async move {
        let mut buffer = [0u8; 4096];
        let Ok((read, peer)) = udp.recv_from(&mut buffer).await else {
            return;
        };
        let _ = read;
        let _ = udp.send_to(b"garbage", peer).await;
    });
    tokio::spawn(async move {
        let Ok((mut stream, _)) = tcp.accept().await else {
            return;
        };
        let mut len = [0u8; 2];
        if stream.read_exact(&mut len).await.is_err() {
            return;
        }
        let mut query = vec![0u8; usize::from(u16::from_be_bytes(len))];
        if stream.read_exact(&mut query).await.is_err() {
            return;
        }
        let reply = reply_to(&query, false);
        let mut framed = Vec::with_capacity(reply.len() + 2);
        framed.extend_from_slice(&(reply.len() as u16).to_be_bytes());
        framed.extend_from_slice(&reply);
        let _ = stream.write_all(&framed).await;
    });

    let query = query_bytes();
    let message = exchange(addr, &query, &expected(&query))
        .await
        .expect("tcp answer");

    assert_eq!(message.metadata.id, 0x1234);
    assert_eq!(message.metadata.message_type, MessageType::Response);
}
