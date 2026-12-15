//! Admin-managed encryption end to end: the REST API configures self-signed
//! and uploaded certificates plus DoT/DoH listeners live, rejected updates
//! leave the previous listeners serving, and settings survive a restart.

mod common;
#[path = "encryption_support/mod.rs"]
mod support;

use std::path::Path;

use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{RData, RecordType};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

use support::{
    api_request, assert_answers, configure_listeners, managed_cert_path, managed_key_path,
    start_api_server, temp_state, wait_for_api,
};

async fn enable_listeners(client: &reqwest::Client, base: &str, dot: u16, doh: u16) -> Value {
    let enable = json!({
        "tlsListen": format!("127.0.0.1:{dot}"),
        "dohListen": format!("127.0.0.1:{doh}"),
        "dohPath": "/dns-query"
    });
    let (status, error) = api_request(
        client,
        Method::PUT,
        &format!("{base}/api/encryption"),
        Some(enable),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(
        error["error"]
            .as_str()
            .is_some_and(|m| m.contains("certificate"))
    );
    error
}

async fn generate_self_signed(client: &reqwest::Client, base: &str) -> Value {
    let (status, generated) = api_request(
        client,
        Method::POST,
        &format!("{base}/api/encryption/certificate/self-signed"),
        Some(json!({ "names": ["localhost", "127.0.0.1"] })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{generated}");
    assert_eq!(generated["certificateSource"], "self-signed");
    assert_eq!(generated["certificateConfigured"], true);
    assert_eq!(generated["running"], json!({ "dot": false, "doh": false }));
    assert!(!generated.to_string().contains("PRIVATE KEY"));
    generated
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn api_configures_dot_doh_and_certificates_live() {
    let db = temp_state("live");
    let (base, _plain, shutdown) = start_api_server(db.clone()).await;
    let client = reqwest::Client::new();
    let initial = wait_for_api(&client, &base).await;
    assert_eq!(
        initial,
        json!({
            "tlsListen": null,
            "dohListen": null,
            "dohPath": "/dns-query",
            "certificateConfigured": false,
            "certificateSource": "none",
            "certificateFingerprint": null,
            "running": { "dot": false, "doh": false }
        })
    );

    let dot_port = common::free_tcp_port().port();
    let doh_port = common::free_tcp_port().port();
    enable_listeners(&client, &base, dot_port, doh_port).await;
    generate_self_signed(&client, &base).await;
    let saved = configure_listeners(&client, &base, dot_port, doh_port).await;
    assert_eq!(saved["certificateSource"], "self-signed");
    let cert_pem = std::fs::read(managed_cert_path(&db)).expect("managed cert");
    let key_pem = std::fs::read(managed_key_path(&db)).expect("managed key");
    assert!(key_pem.starts_with(b"-----BEGIN"));
    assert_answers(dot_port, doh_port, &cert_pem).await;

    bind_conflict_rolls_back(&client, &base, dot_port, doh_port, &cert_pem).await;
    invalid_updates_rejected(&client, &base).await;
    certificate_upload_reloads_and_rejects_mismatch(&client, &base, &db, dot_port, doh_port).await;
    let _ = shutdown.send(());
}

async fn bind_conflict_rolls_back(
    client: &reqwest::Client,
    base: &str,
    dot_port: u16,
    doh_port: u16,
    cert_pem: &[u8],
) {
    // A live listener occupying the new port makes the update fail and roll back.
    let blocker = std::net::TcpListener::bind("127.0.0.1:0").expect("blocker");
    let busy = blocker.local_addr().expect("busy addr");
    let (status, conflict) = api_request(
        client,
        Method::PUT,
        &format!("{base}/api/encryption"),
        Some(json!({ "tlsListen": busy.to_string(), "dohListen": null, "dohPath": "/dns-query" })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{conflict}");
    drop(blocker);
    let (_, current) =
        api_request(client, Method::GET, &format!("{base}/api/encryption"), None).await;
    assert_eq!(current["tlsListen"], format!("127.0.0.1:{dot_port}"));
    assert_eq!(current["dohListen"], format!("127.0.0.1:{doh_port}"));
    assert_eq!(current["running"], json!({ "dot": true, "doh": true }));
    assert_answers(dot_port, doh_port, cert_pem).await;
}

async fn invalid_updates_rejected(client: &reqwest::Client, base: &str) {
    for body in [
        json!({ "tlsListen": "bad", "dohListen": null, "dohPath": "/dns-query" }),
        json!({ "tlsListen": null, "dohListen": null, "dohPath": "no-slash" }),
    ] {
        let (status, _) = api_request(
            client,
            Method::PUT,
            &format!("{base}/api/encryption"),
            Some(body),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }
}

async fn certificate_upload_reloads_and_rejects_mismatch(
    client: &reqwest::Client,
    base: &str,
    db: &Path,
    dot_port: u16,
    doh_port: u16,
) {
    let other = rcgen::generate_simple_self_signed(vec![
        "localhost".into(),
        "127.0.0.1".into(),
        "other.example".into(),
    ])
    .expect("cert");
    let cert_before = std::fs::read(managed_cert_path(db)).expect("cert");
    let (status, mismatch) = api_request(
        client,
        Method::POST,
        &format!("{base}/api/encryption/certificate"),
        Some(json!({
            "certPem": other.cert.pem(),
            "keyPem": other.signing_key.serialize_pem()
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{mismatch}");
    assert_eq!(mismatch["certificateSource"], "uploaded");
    assert_ne!(mismatch["certificateFingerprint"], json!("11".repeat(32)));
    assert!(!mismatch.to_string().contains("PRIVATE KEY"));
    let uploaded_pem = std::fs::read(managed_cert_path(db)).expect("uploaded cert");
    assert_ne!(uploaded_pem, cert_before);
    assert_answers(dot_port, doh_port, &uploaded_pem).await;

    let wrong = rcgen::generate_simple_self_signed(vec!["wrong.example".into()]).expect("cert");
    let (status, bad) = api_request(
        client,
        Method::POST,
        &format!("{base}/api/encryption/certificate"),
        Some(json!({
            "certPem": String::from_utf8(uploaded_pem.clone()).expect("pem utf8"),
            "keyPem": wrong.signing_key.serialize_pem()
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}");
    assert!(!bad.to_string().contains("PRIVATE KEY"));
    assert_eq!(
        std::fs::read(managed_cert_path(db)).expect("cert"),
        uploaded_pem
    );
    assert_answers(dot_port, doh_port, &uploaded_pem).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn encryption_settings_persist_across_restart() {
    let db = temp_state("persist");
    let (base, _plain, shutdown) = start_api_server(db.clone()).await;
    let client = reqwest::Client::new();
    generate_self_signed(&client, &base).await;
    let dot_port = common::free_tcp_port().port();
    let doh_port = common::free_tcp_port().port();
    configure_listeners(&client, &base, dot_port, doh_port).await;
    let _ = shutdown.send(());
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;

    let (base_two, plain_two, shutdown_two) = start_api_server(db.clone()).await;
    let view = wait_for_api(&client, &base_two).await;
    assert_eq!(view["tlsListen"], format!("127.0.0.1:{dot_port}"));
    assert_eq!(view["dohListen"], format!("127.0.0.1:{doh_port}"));
    assert_eq!(view["certificateConfigured"], true);
    assert_eq!(view["certificateSource"], "self-signed");
    assert_eq!(view["running"], json!({ "dot": true, "doh": true }));
    let cert_pem = std::fs::read(managed_cert_path(&db)).expect("cert");
    assert_answers(dot_port, doh_port, &cert_pem).await;

    disable_keeps_plain_dns(&client, &base_two, plain_two).await;
    let _ = shutdown_two.send(());
}

async fn disable_keeps_plain_dns(
    client: &reqwest::Client,
    base: &str,
    plain: std::net::SocketAddr,
) {
    let (status, off) = api_request(
        client,
        Method::PUT,
        &format!("{base}/api/encryption"),
        Some(json!({ "tlsListen": null, "dohListen": null, "dohPath": "/dns-query" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{off}");
    assert_eq!(off["running"], json!({ "dot": false, "doh": false }));
    let (_, current) =
        api_request(client, Method::GET, &format!("{base}/api/encryption"), None).await;
    assert_eq!(current["running"], json!({ "dot": false, "doh": false }));
    let client_udp = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("udp");
    let payload = common::query_bytes(0x5555, "clean.example.com.", RecordType::A);
    let reply = common::ask(&client_udp, &payload, plain, 0x5555).await;
    assert_eq!(&reply.answers[0].data, &RData::A(A(common::UPSTREAM_A)));
}
