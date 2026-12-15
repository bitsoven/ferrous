//! Helpers for the admin encryption integration tests.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use hickory_proto::op::{Message, ResponseCode};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{RData, RecordType};
use reqwest::{Method, StatusCode};
use rustls::RootCertStore;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::common;

pub fn temp_state(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "ferrous-enc-it-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    std::fs::create_dir_all(&dir).expect("temp dir");
    dir.join("state.db")
}

pub async fn api_request(
    client: &reqwest::Client,
    method: Method,
    url: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = client.request(method, url);
    if let Some(body) = body {
        builder = builder.json(&body);
    }
    let response = builder.send().await.expect("api request");
    let status = response.status();
    let text = response.text().await.expect("api body");
    let value = serde_json::from_str(&text).unwrap_or_else(|_| panic!("not json: {text}"));
    (status, value)
}

pub async fn wait_for_api(client: &reqwest::Client, base: &str) -> Value {
    for _ in 0..80 {
        if let Ok(response) = client.get(format!("{base}/api/encryption")).send().await
            && response.status().is_success()
        {
            return response.json().await.expect("json");
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("admin API never became ready");
}

pub async fn start_api_server(
    db: PathBuf,
) -> (
    String,
    std::net::SocketAddr,
    tokio::sync::oneshot::Sender<()>,
) {
    let api_addr = common::free_tcp_port();
    let upstream = common::spawn_sink_upstream();
    let (plain, shutdown) = common::start_server(upstream, |config| {
        config.state_db = Some(db);
        config.api_listen = Some(api_addr);
    })
    .await;
    let base = format!("http://{api_addr}");
    let client = reqwest::Client::new();
    wait_for_api(&client, &base).await;
    (base, plain, shutdown)
}

pub fn managed_cert_path(db: &Path) -> PathBuf {
    db.parent().expect("parent").join("tls/cert.pem")
}

pub fn managed_key_path(db: &Path) -> PathBuf {
    db.parent().expect("parent").join("tls/key.pem")
}

fn doh_client(cert_pem: &[u8]) -> reqwest::Client {
    let certificate = reqwest::Certificate::from_pem(cert_pem).expect("reqwest cert");
    reqwest::Client::builder()
        .add_root_certificate(certificate)
        .http2_prior_knowledge()
        .build()
        .expect("doh client")
}

async fn doh_query(port: u16, cert_pem: &[u8], payload: &[u8]) -> Message {
    let client = doh_client(cert_pem);
    let url = format!("https://localhost:{port}/dns-query");
    let mut last_error = String::new();
    for _ in 0..60 {
        match client
            .post(&url)
            .header("content-type", "application/dns-message")
            .body(payload.to_vec())
            .send()
            .await
        {
            Ok(response) if response.status().is_success() => {
                let body = response.bytes().await.expect("doh body");
                return Message::from_vec(&body).expect("doh response decodes");
            }
            Ok(response) => last_error = format!("status {}", response.status()),
            Err(err) => last_error = err.to_string(),
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("doh query never succeeded: {last_error}");
}

async fn dot_query(port: u16, cert_pem: &[u8], payload: &[u8]) -> Message {
    let mut roots = RootCertStore::empty();
    let der = CertificateDer::from_pem_slice(cert_pem).expect("parse cert pem");
    roots.add(der).expect("add root");
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
        hickory_server::net::tls::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("tls versions")
    .with_root_certificates(roots)
    .with_no_client_auth();
    config.alpn_protocols = vec![b"dot".to_vec()];
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));

    for _ in 0..60 {
        let attempt: std::io::Result<Message> = async {
            let tcp = TcpStream::connect(("127.0.0.1", port)).await?;
            let name = ServerName::try_from("localhost")
                .map_err(|err| std::io::Error::other(err.to_string()))?;
            let mut stream = connector.connect(name, tcp).await?;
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
        .await;
        if let Ok(message) = attempt {
            return message;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("dot query never succeeded");
}

pub async fn configure_listeners(
    client: &reqwest::Client,
    base: &str,
    dot: u16,
    doh: u16,
) -> Value {
    let (status, saved) = api_request(
        client,
        Method::PUT,
        &format!("{base}/api/encryption"),
        Some(json!({
            "tlsListen": format!("127.0.0.1:{dot}"),
            "dohListen": format!("127.0.0.1:{doh}"),
            "dohPath": "/dns-query"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    assert_eq!(saved["running"], json!({ "dot": true, "doh": true }));
    saved
}

pub async fn assert_answers(dot: u16, doh: u16, cert_pem: &[u8]) {
    let doh_payload = common::query_bytes(0x4321, "clean.example.com.", RecordType::A);
    let doh = doh_query(doh, cert_pem, &doh_payload).await;
    assert_eq!(doh.metadata.response_code, ResponseCode::NoError);
    assert_eq!(&doh.answers[0].data, &RData::A(A(common::UPSTREAM_A)));

    let dot_payload = common::query_bytes(0x1234, "clean.example.com.", RecordType::A);
    let dot_reply = dot_query(dot, cert_pem, &dot_payload).await;
    assert_eq!(dot_reply.metadata.response_code, ResponseCode::NoError);
    assert_eq!(&dot_reply.answers[0].data, &RData::A(A(common::UPSTREAM_A)));
}
