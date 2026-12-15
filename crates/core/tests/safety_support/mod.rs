//! Shared helpers for the rewrites and Safe Search integration tests.

#![allow(dead_code)]

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hickory_proto::op::{Message, ResponseCode};
use hickory_proto::rr::rdata::{A, AAAA};
use hickory_proto::rr::{RData, Record, RecordType};
use serde_json::{Value, json};
use tokio::net::UdpSocket;

use crate::common;

pub type SeenQueries = Arc<Mutex<Vec<(String, u16)>>>;

pub fn temp_path(tag: &str, ext: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "ferrous-safety-it-{tag}-{}.{ext}",
        std::process::id()
    ));
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
    }
    path
}

pub async fn json_of(response: reqwest::Response) -> Value {
    let status = response.status();
    let text = response.text().await.expect("body");
    assert!(status.is_success(), "unexpected HTTP {status}: {text}");
    serde_json::from_str(&text).unwrap_or_else(|_| panic!("not json: {text}"))
}

pub async fn wait_for_api(client: &reqwest::Client, base: &str) {
    for _ in 0..60 {
        if let Ok(response) = client.get(format!("{base}/api/status")).send().await
            && response.status().is_success()
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("admin API never became ready");
}

fn mock_data(name: &str, qtype: RecordType) -> Option<RData> {
    if qtype == RecordType::A {
        let ip = match name {
            "forcesafesearch.google.com" => Ipv4Addr::new(203, 0, 113, 10),
            "strict.bing.com" => Ipv4Addr::new(203, 0, 113, 11),
            "restrict.youtube.com" => Ipv4Addr::new(203, 0, 113, 12),
            "safe.duckduckgo.com" => Ipv4Addr::new(203, 0, 113, 13),
            "family.yandex.com.tr" => Ipv4Addr::new(203, 0, 113, 14),
            "safe.ecosia.org" => Ipv4Addr::new(203, 0, 113, 15),
            "safe.pixabay.com" => Ipv4Addr::new(203, 0, 113, 16),
            "target.home.lan" => Ipv4Addr::new(203, 0, 113, 20),
            "www.google.com" => Ipv4Addr::new(203, 0, 113, 99),
            "www.bing.com" => Ipv4Addr::new(203, 0, 113, 98),
            "missing.home.lan" => return None,
            _ => common::UPSTREAM_A,
        };
        return Some(RData::A(A(ip)));
    }
    if qtype == RecordType::AAAA {
        let ip = match name {
            "target.home.lan" => Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x20),
            "missing.home.lan" => return None,
            _ => Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 5),
        };
        return Some(RData::AAAA(AAAA(ip)));
    }
    None
}

/// Mock upstream: answers known safe/rewrite targets with distinct addresses,
/// records every queried (name, type) and ignores junk.
pub fn spawn_mock_upstream() -> (SocketAddr, SeenQueries) {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("mock bind");
    let addr = socket.local_addr().expect("mock addr");
    socket.set_nonblocking(true).expect("nonblocking");
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);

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
                let mut response = Message::response(request.metadata.id, request.metadata.op_code);
                for query in &request.queries {
                    response.add_query(query.clone());
                }
                response.metadata.recursion_available = true;
                response.metadata.response_code = ResponseCode::NoError;
                if let Some(query) = request.queries.first() {
                    let name = query
                        .name()
                        .to_string()
                        .trim_end_matches('.')
                        .to_ascii_lowercase();
                    let qtype = query.query_type();
                    log.lock()
                        .expect("mock log lock")
                        .push((name.clone(), u16::from(qtype)));
                    if let Some(rdata) = mock_data(&name, qtype) {
                        let record = Record::from_rdata(query.name().clone(), 120, rdata);
                        response.add_answer(record);
                    }
                }
                let bytes = response.to_vec().expect("mock encodes");
                socket.send_to(&bytes, peer).await.expect("mock send");
            }
        });
    });

    (addr, seen)
}

pub async fn query(
    client: &UdpSocket,
    listen: SocketAddr,
    id: u16,
    name: &str,
    qtype: RecordType,
) -> Message {
    let payload = common::query_bytes(id, name, qtype);
    common::ask(client, &payload, listen, id).await
}

pub fn question_name(message: &Message) -> String {
    message
        .queries
        .first()
        .expect("question")
        .name()
        .to_string()
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

pub fn only_rdata(message: &Message) -> &RData {
    assert_eq!(message.answers.len(), 1, "expected one answer: {message:?}");
    &message.answers[0].data
}

pub async fn wait_for_log_entry(
    http: &reqwest::Client,
    base: &str,
    name: &str,
    reason: &str,
) -> Value {
    for _ in 0..80 {
        if let Ok(response) = http
            .get(format!("{base}/api/querylog?limit=200"))
            .send()
            .await
            && response.status().is_success()
        {
            let page: Value = response.json().await.expect("query log json");
            if let Some(entry) = page["entries"].as_array().and_then(|entries| {
                entries
                    .iter()
                    .find(|entry| entry["name"] == name && entry["reason"] == reason)
            }) {
                return entry.clone();
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("query log never showed {name} with reason {reason}");
}

pub fn rewrite_body(domain: &str, answer: &str, kind: Option<&str>) -> Value {
    match kind {
        Some(kind) => json!({ "domain": domain, "answer": answer, "kind": kind }),
        None => json!({ "domain": domain, "answer": answer }),
    }
}
