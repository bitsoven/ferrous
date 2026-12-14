//! Phase 2 DNS-over-TLS and DNS-over-HTTPS serving, verified with a generated
//! self-signed certificate over real TLS sockets (not a mocked transport).

mod common;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use hickory_proto::op::{Message, ResponseCode};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{RData, RecordType};
use rustls::RootCertStore;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

struct TlsFiles {
    cert: PathBuf,
    key: PathBuf,
    cert_pem: Vec<u8>,
}

fn write_cert(tag: &str) -> TlsFiles {
    let generated =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string(), "127.0.0.1".to_string()])
            .expect("generate cert");
    let cert_pem = generated.cert.pem().into_bytes();
    let key_pem = generated.signing_key.serialize_pem().into_bytes();

    let dir = std::env::temp_dir().join(format!("ferrous-tls-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("create cert dir");
    let cert = dir.join("cert.pem");
    let key = dir.join("key.pem");
    std::fs::write(&cert, &cert_pem).expect("write cert");
    std::fs::write(&key, &key_pem).expect("write key");

    TlsFiles {
        cert,
        key,
        cert_pem,
    }
}

fn root_store(cert_pem: &[u8]) -> RootCertStore {
    let mut roots = RootCertStore::empty();
    let der = CertificateDer::from_pem_slice(cert_pem).expect("parse cert pem");
    roots.add(der).expect("add root");
    roots
}

async fn dot_query(port: u16, roots: RootCertStore, payload: &[u8]) -> std::io::Result<Message> {
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
        hickory_server::net::tls::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("tls versions")
    .with_root_certificates(roots)
    .with_no_client_auth();
    config.alpn_protocols = vec![b"dot".to_vec()];

    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let tcp = TcpStream::connect(("127.0.0.1", port)).await?;
    let server_name = ServerName::try_from("localhost").expect("server name");
    let mut stream = connector.connect(server_name, tcp).await?;

    let mut framed = Vec::with_capacity(payload.len() + 2);
    framed.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    framed.extend_from_slice(payload);
    stream.write_all(&framed).await?;

    let mut len = [0u8; 2];
    stream.read_exact(&mut len).await?;
    let mut response = vec![0u8; usize::from(u16::from_be_bytes(len))];
    stream.read_exact(&mut response).await?;

    Message::from_vec(&response)
        .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err))
}

/// The TLS listener is registered just after the UDP one, so retry the
/// handshake briefly instead of assuming it is up.
async fn dot_query_retrying(port: u16, roots: RootCertStore, payload: &[u8]) -> Message {
    for _ in 0..40 {
        match dot_query(port, roots.clone(), payload).await {
            Ok(message) => return message,
            Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
        }
    }
    dot_query(port, roots, payload)
        .await
        .expect("dns-over-tls query")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn serves_dns_over_tls() {
    let tls = write_cert("dot");
    let tls_addr = common::free_tcp_port();
    let list = std::env::temp_dir().join(format!("ferrous-tls-list-{}.txt", std::process::id()));
    std::fs::write(&list, "ads.example.com\n").expect("write list");

    let upstream = common::spawn_sink_upstream();
    let (_udp, _shutdown) = common::start_server(upstream, |config| {
        config.tls_listen = Some(tls_addr);
        config.tls_cert = Some(tls.cert.clone());
        config.tls_key = Some(tls.key.clone());
        config.lists.push(ferrous_core::config::ListSource {
            url: list.to_string_lossy().into_owned(),
            interval_hours: 1,
            format: "plain".to_string(),
            category: "ads".to_string(),
            action: "block".to_string(),
        });
    })
    .await;

    let roots = root_store(&tls.cert_pem);
    let payload = common::query_bytes(0x1234, "clean.example.com.", RecordType::A);
    let message = dot_query_retrying(tls_addr.port(), roots.clone(), &payload).await;

    assert_eq!(message.metadata.id, 0x1234);
    assert_eq!(message.metadata.response_code, ResponseCode::NoError);
    assert_eq!(&message.answers[0].data, &RData::A(A(common::UPSTREAM_A)));

    // The same handler (and blocklist) applies to the TLS listener.
    let blocked = common::query_bytes(0x1235, "ads.example.com.", RecordType::A);
    let message = dot_query_retrying(tls_addr.port(), roots, &blocked).await;
    assert_eq!(
        &message.answers[0].data,
        &RData::A(A(std::net::Ipv4Addr::UNSPECIFIED))
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn serves_dns_over_https() {
    let tls = write_cert("doh");
    let doh_addr = common::free_tcp_port();
    let upstream = common::spawn_sink_upstream();
    let (_udp, _shutdown) = common::start_server(upstream, |config| {
        config.doh_listen = Some(doh_addr);
        config.tls_cert = Some(tls.cert.clone());
        config.tls_key = Some(tls.key.clone());
    })
    .await;

    let certificate = reqwest::Certificate::from_pem(&tls.cert_pem).expect("reqwest cert");
    let client = reqwest::Client::builder()
        .add_root_certificate(certificate)
        .http2_prior_knowledge()
        .build()
        .expect("doh client");

    let payload = common::query_bytes(0x4321, "clean.example.com.", RecordType::A);
    let url = format!("https://localhost:{}/dns-query", doh_addr.port());

    let response = {
        let mut attempt = None;
        for _ in 0..40 {
            let result = client
                .post(&url)
                .header("content-type", "application/dns-message")
                .body(payload.clone())
                .send()
                .await;
            match result {
                Ok(response) if response.status().is_success() => {
                    attempt = Some(Ok(response));
                    break;
                }
                other => attempt = Some(other),
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        attempt.expect("an attempt was made").expect("doh response")
    };
    assert_eq!(response.status(), 200);

    let body = response.bytes().await.expect("doh body");
    let message = Message::from_vec(&body).expect("doh response decodes");
    assert_eq!(message.metadata.id, 0x4321);
    assert_eq!(message.metadata.response_code, ResponseCode::NoError);
    assert_eq!(&message.answers[0].data, &RData::A(A(common::UPSTREAM_A)));

    // hickory matches the path exactly; a wrong path must not answer.
    let wrong = format!("https://localhost:{}/wrong-path", doh_addr.port());
    let result = tokio::time::timeout(
        Duration::from_secs(5),
        client
            .post(&wrong)
            .header("content-type", "application/dns-message")
            .body(payload)
            .send(),
    )
    .await;
    let succeeded = matches!(&result, Ok(Ok(response)) if response.status().is_success());
    assert!(!succeeded, "wrong DoH path must not succeed");
}
