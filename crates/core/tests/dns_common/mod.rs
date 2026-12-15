//! Shared helpers for the runtime `/api/dns` integration tests.
//! Kept self-contained so other worktrees do not collide on `tests/common`.

#![allow(dead_code)]

use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use ferrous_core::{Config, Upstream};
use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{RData, Record, RecordType};
use serde_json::{Value, json};
use tokio::net::UdpSocket;
use tokio::sync::oneshot;

use crate::common;

pub struct Harness {
    pub listen: SocketAddr,
    pub api_addr: SocketAddr,
    pub base: String,
    pub http: reqwest::Client,
    shutdown: Option<oneshot::Sender<()>>,
    join: Option<tokio::task::JoinHandle<()>>,
}

impl Harness {
    pub async fn start(upstream: SocketAddr, db: PathBuf, extra: impl FnOnce(&mut Config)) -> Self {
        let listen = common::free_port();
        let api_addr = common::free_tcp_port();
        let mut config = Config {
            listen: vec![listen],
            upstream: vec![Upstream::Udp(upstream)],
            state_db: Some(db),
            api_listen: Some(api_addr),
            ..Config::default()
        };
        extra(&mut config);

        let (shutdown, wait) = oneshot::channel();
        let join = tokio::spawn(async move {
            let result = ferrous_core::serve(config, async {
                let _ = wait.await;
            })
            .await;
            assert!(result.is_ok(), "server failed: {result:?}");
        });

        let http = reqwest::Client::new();
        let base = format!("http://{api_addr}");
        for _ in 0..100 {
            if let Ok(response) = http.get(format!("{base}/api/status")).send().await
                && response.status().is_success()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        for _ in 0..100 {
            if UdpSocket::bind(listen).await.is_err() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        Self {
            listen,
            api_addr,
            base,
            http,
            shutdown: Some(shutdown),
            join: Some(join),
        }
    }

    pub async fn stop(mut self) {
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(());
        }
        if let Some(join) = self.join.take() {
            let _ = tokio::time::timeout(Duration::from_secs(5), join).await;
        }
    }

    pub async fn get_dns(&self) -> Value {
        let response = self
            .http
            .get(format!("{}/api/dns", self.base))
            .send()
            .await
            .expect("GET /api/dns");
        let status = response.status();
        let text = response.text().await.expect("body");
        assert!(status.is_success(), "GET /api/dns failed: {status} {text}");
        serde_json::from_str(&text).expect("dns json")
    }

    pub async fn put_dns(&self, settings: Value) -> Value {
        let response = self
            .http
            .put(format!("{}/api/dns", self.base))
            .json(&settings)
            .send()
            .await
            .expect("PUT /api/dns");
        let status = response.status();
        let text = response.text().await.expect("body");
        assert!(status.is_success(), "PUT /api/dns failed: {status} {text}");
        serde_json::from_str(&text).expect("dns json")
    }

    pub async fn update_dns(&self, change: impl FnOnce(&mut Value)) -> Value {
        let mut settings = self.get_dns().await;
        change(&mut settings);
        self.put_dns(settings).await
    }

    pub async fn put_dns_rejected(&self, settings: Value) -> Value {
        let response = self
            .http
            .put(format!("{}/api/dns", self.base))
            .json(&settings)
            .send()
            .await
            .expect("PUT /api/dns");
        let status = response.status();
        let text = response.text().await.expect("body");
        assert_eq!(status.as_u16(), 400, "expected 400, got {status}: {text}");
        serde_json::from_str(&text).expect("error json")
    }

    pub async fn query(&self, id: u16, name: &str, qtype: RecordType) -> Message {
        let client = UdpSocket::bind("127.0.0.1:0").await.expect("client bind");
        let payload = common::query_bytes(id, name, qtype);
        common::ask(&client, &payload, self.listen, id).await
    }

    pub async fn query_a(&self, id: u16, name: &str) -> Message {
        self.query(id, name, RecordType::A).await
    }

    /// Waits for a query-log entry matching `matcher` through the REST API.
    pub async fn wait_log_entry(&self, matcher: impl Fn(&Value) -> bool) -> Value {
        for _ in 0..80 {
            if let Ok(response) = self
                .http
                .get(format!("{}/api/querylog?limit=100", self.base))
                .send()
                .await
                && let Ok(page) = response.json::<Value>().await
                && let Some(entry) = page["entries"]
                    .as_array()
                    .and_then(|entries| entries.iter().find(|entry| matcher(entry)))
            {
                return entry.clone();
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("query log never showed the expected entry");
    }
}

pub fn settings_defaults() -> Value {
    json!({
        "upstreams": ["udp://1.1.1.1:53"],
        "loadBalance": "sequential",
        "fallbackUpstreams": [],
        "perDomainUpstreams": [],
        "privateReverseServers": [],
        "cache": { "enabled": true, "capacity": 10000, "minTtl": 0, "maxTtl": 0 },
        "enableIpv6": true,
        "allowedClients": [],
        "disallowedClients": [],
        "disallowedDomains": [],
        "rateLimit": { "enabled": false, "requestsPerSecond": 100, "burst": 200 },
        "rebindingProtection": { "enabled": false, "allowedDomains": [] }
    })
}

pub fn answer_ip(message: &Message) -> Option<Ipv4Addr> {
    match message.answers.first().map(|record| &record.data) {
        Some(RData::A(A(ip))) => Some(*ip),
        _ => None,
    }
}

pub fn upstream_spec(addr: SocketAddr) -> String {
    Upstream::Udp(addr).to_string()
}

pub fn dead_upstream() -> SocketAddr {
    common::free_port()
}

/// Mock upstream that answers every query with `ip` (A record, `ttl`).
pub fn spawn_mock_upstream(ip: Ipv4Addr, ttl: u32) -> (SocketAddr, Arc<AtomicUsize>) {
    spawn_upstream_with_delay(ip, ttl, None)
}

/// Like [`spawn_mock_upstream`] but delays each reply, to test racing.
pub fn spawn_delayed_upstream(
    ip: Ipv4Addr,
    ttl: u32,
    delay: Duration,
) -> (SocketAddr, Arc<AtomicUsize>) {
    spawn_upstream_with_delay(ip, ttl, Some(delay))
}

fn spawn_upstream_with_delay(
    ip: Ipv4Addr,
    ttl: u32,
    delay: Option<Duration>,
) -> (SocketAddr, Arc<AtomicUsize>) {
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
                counter.fetch_add(1, Ordering::Relaxed);
                let reply = mock_reply(&request, ip, ttl);
                if let Some(delay) = delay {
                    tokio::time::sleep(delay).await;
                }
                let _ = socket.send_to(&reply, peer).await;
            }
        });
    });

    (addr, hits)
}

/// Bound socket that receives queries and never answers, forcing a timeout.
pub fn spawn_silent_upstream() -> SocketAddr {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("silent bind");
    let addr = socket.local_addr().expect("silent addr");
    std::thread::spawn(move || {
        let mut buffer = [0u8; 4096];
        loop {
            let _ = socket.recv_from(&mut buffer);
        }
    });
    addr
}

fn mock_reply(request: &Message, ip: Ipv4Addr, ttl: u32) -> Vec<u8> {
    let mut response = Message::response(request.metadata.id, request.metadata.op_code);
    for query in &request.queries {
        response.add_query(query.clone());
    }
    response.metadata.recursion_available = true;
    response.metadata.response_code = ResponseCode::NoError;
    if let Some(query) = request.queries.first() {
        let record = Record::from_rdata(query.name().clone(), ttl, RData::A(A(ip)));
        response.add_answer(record);
    }
    response.to_vec().expect("mock encodes")
}

/// Builds a raw DNS query for tests that need custom encoding.
pub fn raw_query(id: u16, name: &str, qtype: RecordType) -> Vec<u8> {
    let mut message = Message::new(id, MessageType::Query, OpCode::Query);
    message.add_query(Query::query(name.parse().expect("name"), qtype));
    message.to_vec().expect("query encodes")
}
