//! Phase 2 encrypted upstreams: DoT and DoH through the real server, against
//! fake resolvers that speak real TLS on loopback.

mod common;

use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use hickory_proto::op::{Header, HeaderCounts, Message, Metadata, ResponseCode};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{RData, Record, RecordType};
use hickory_server::Server;
use hickory_server::net::runtime::Time;
use hickory_server::server::{Request, RequestHandler, ResponseHandler, ResponseInfo};
use hickory_server::zone_handler::MessageResponseBuilder;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::ResolvesServerCert;
use rustls::sign::{CertifiedKey, SingleCertAndKey};
use tokio::net::UdpSocket;

/// Answer the fake upstream gives, distinct from the plain sink's address.
const RESOLVER_A: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 7);

struct StaticAnswer;

#[async_trait]
impl RequestHandler for StaticAnswer {
    async fn handle_request<R: ResponseHandler, T: Time>(
        &self,
        request: &Request,
        mut response_handle: R,
    ) -> ResponseInfo {
        let answers: Vec<Record> = request
            .queries
            .queries()
            .first()
            .filter(|query| query.query_type() == RecordType::A)
            .map(|query| {
                Record::from_rdata(query.original().name().clone(), 60, RData::A(A(RESOLVER_A)))
            })
            .into_iter()
            .collect();

        let mut metadata = Metadata::response_from_request(&request.metadata);
        metadata.recursion_available = true;
        metadata.response_code = ResponseCode::NoError;

        let empty: &[Record] = &[];
        let response = MessageResponseBuilder::new(&request.queries, request.edns.as_ref())
            .build(metadata, &answers, empty, empty, empty);

        match response_handle.send_response(response).await {
            Ok(info) => info,
            Err(_) => {
                let mut metadata = Metadata::response_from_request(&request.metadata);
                metadata.response_code = ResponseCode::ServFail;
                ResponseInfo::from(Header {
                    metadata,
                    counts: HeaderCounts::default(),
                })
            }
        }
    }
}

struct TestCert {
    cert_path: PathBuf,
    key_path: PathBuf,
}

fn write_cert(tag: &str) -> TestCert {
    let generated =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string(), "127.0.0.1".to_string()])
            .expect("generate cert");

    let dir = std::env::temp_dir().join(format!("ferrous-up-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("create cert dir");
    let cert_path = dir.join("cert.pem");
    let key_path = dir.join("key.pem");
    std::fs::write(&cert_path, generated.cert.pem()).expect("write cert");
    std::fs::write(&key_path, generated.signing_key.serialize_pem()).expect("write key");

    TestCert {
        cert_path,
        key_path,
    }
}

fn resolver(cert: &Path, key: &Path) -> Arc<dyn ResolvesServerCert> {
    let chain = CertificateDer::pem_file_iter(cert)
        .expect("read chain")
        .collect::<Result<Vec<_>, _>>()
        .expect("parse chain");
    let private_key = PrivateKeyDer::from_pem_file(key).expect("parse key");
    let certified = CertifiedKey::from_der(
        chain,
        private_key,
        &hickory_server::net::tls::default_provider(),
    )
    .expect("certified key");
    Arc::new(SingleCertAndKey::from(certified))
}

async fn spawn_dot_upstream(certs: &TestCert) -> SocketAddr {
    let addr = common::free_tcp_port();
    let mut server = Server::new(StaticAnswer);
    server
        .register_tls_listener(
            tokio::net::TcpListener::bind(addr).await.expect("bind dot"),
            Duration::from_secs(5),
            resolver(&certs.cert_path, &certs.key_path),
        )
        .expect("register dot listener");
    tokio::spawn(async move {
        let _ = server.block_until_done().await;
    });
    addr
}

async fn spawn_doh_upstream(certs: &TestCert) -> SocketAddr {
    let addr = common::free_tcp_port();
    let mut server = Server::new(StaticAnswer);
    server
        .register_https_listener(
            tokio::net::TcpListener::bind(addr).await.expect("bind doh"),
            Duration::from_secs(5),
            resolver(&certs.cert_path, &certs.key_path),
            None,
            "/dns-query".to_string(),
        )
        .expect("register https listener");
    tokio::spawn(async move {
        let _ = server.block_until_done().await;
    });
    addr
}

/// Retries until the fake upstream (started in a task) answers, or gives up.
async fn query_until_expected(
    client: &UdpSocket,
    listen: SocketAddr,
    name: &str,
    qtype: RecordType,
    expected: Ipv4Addr,
) -> Message {
    let mut last = None;
    for attempt in 0..30u16 {
        let id = 0x1000 + attempt;
        let payload = common::query_bytes(id, name, qtype);
        let message = common::ask(client, &payload, listen, id).await;
        let matched = message
            .answers
            .first()
            .is_some_and(|record| record.data == RData::A(A(expected)));
        if matched {
            return message;
        }
        last = Some(message);
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("upstream never answered with {expected}: {last:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dot_upstream_is_used() {
    let certs = write_cert("dot");
    let dot_addr = spawn_dot_upstream(&certs).await;

    let upstream = common::spawn_sink_upstream();
    let (listen, _shutdown) = common::start_server(upstream, |config| {
        config.upstream = vec![ferrous_core::Upstream::Tls {
            addr: dot_addr,
            server_name: "localhost".to_string(),
        }];
        config.upstream_ca_cert = Some(certs.cert_path.clone());
    })
    .await;

    let client = UdpSocket::bind("127.0.0.1:0").await.expect("client bind");
    query_until_expected(
        &client,
        listen,
        "encrypted.example.com.",
        RecordType::A,
        RESOLVER_A,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn doh_upstream_is_used() {
    let certs = write_cert("doh");
    let doh_addr = spawn_doh_upstream(&certs).await;

    let upstream = common::spawn_sink_upstream();
    let (listen, _shutdown) = common::start_server(upstream, |config| {
        config.upstream = vec![ferrous_core::Upstream::Https {
            url: format!("https://localhost:{}/dns-query", doh_addr.port()),
        }];
        config.upstream_ca_cert = Some(certs.cert_path.clone());
    })
    .await;

    let client = UdpSocket::bind("127.0.0.1:0").await.expect("client bind");
    query_until_expected(
        &client,
        listen,
        "encrypted.example.com.",
        RecordType::A,
        RESOLVER_A,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn falls_back_to_the_next_upstream() {
    // A port nobody listens on; DoT connect fails immediately.
    let dead = common::free_tcp_port();
    let (upstream, _hits) = common::spawn_counting_sink_upstream();

    let (listen, _shutdown) = common::start_server(upstream, |config| {
        config.upstream = vec![
            ferrous_core::Upstream::Tls {
                addr: dead,
                server_name: "localhost".to_string(),
            },
            ferrous_core::Upstream::Udp(upstream),
        ];
    })
    .await;

    let client = UdpSocket::bind("127.0.0.1:0").await.expect("client bind");
    query_until_expected(
        &client,
        listen,
        "fallback.example.com.",
        RecordType::A,
        common::UPSTREAM_A,
    )
    .await;
}
