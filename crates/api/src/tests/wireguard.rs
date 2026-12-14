use axum::http::{Method, StatusCode};
use serde_json::json;

use super::{call, test_app};

fn seed_peer() -> serde_json::Value {
    json!({
        "id": 1,
        "name": "phone",
        "tunnelIp": "10.64.0.2",
        "publicKey": "pk-1",
        "enabled": true,
        "keepaliveSecs": 25,
        "createdUnix": 1_700_000_000,
        "clientConfigured": false,
    })
}

#[tokio::test]
async fn get_wireguard_enabled_and_disabled_shapes() {
    let (backend, app) = test_app();

    let (status, body) = call(&app, Method::GET, "/api/wireguard", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body,
        json!({
            "enabled": true,
            "listen": "0.0.0.0:51820",
            "dnsIp": "10.64.0.1",
            "serverPublicKey": "server-pk",
            "peers": [seed_peer()],
        })
    );

    backend.set_wireguard_enabled(false);
    let (status, body) = call(&app, Method::GET, "/api/wireguard", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["enabled"], false);
    assert_eq!(body["peers"], json!([seed_peer()]));
    assert!(body.get("enabled").is_some());
}

#[tokio::test]
async fn post_peer_returns_private_key_and_optional_client_config() {
    let (_backend, app) = test_app();

    let (status, created) = call(
        &app,
        Method::POST,
        "/api/wireguard/peers",
        Some(json!({
            "name": "tablet",
            "tunnelIp": "10.64.0.3",
            "keepaliveSecs": 30,
            "endpoint": "vpn.example.com:51820",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(created["peer"]["name"], "tablet");
    assert_eq!(created["peer"]["tunnelIp"], "10.64.0.3");
    assert_eq!(created["peer"]["keepaliveSecs"], 30);
    assert_eq!(created["peer"]["publicKey"], "pk-101");
    assert_eq!(created["peer"]["createdUnix"], 1_700_000_000);
    assert_eq!(created["peer"]["clientConfigured"], false);
    assert_eq!(created["privateKey"], "priv-101");
    let config = created["clientConfig"]
        .as_str()
        .expect("clientConfig string");
    assert!(config.contains("vpn.example.com:51820"));
    assert!(
        !created
            .as_object()
            .expect("object")
            .contains_key("client_config")
    );

    let (status, created) = call(
        &app,
        Method::POST,
        "/api/wireguard/peers",
        Some(json!({ "tunnelIp": "10.64.0.4" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(created["peer"]["name"], "peer-102");
    assert_eq!(created["privateKey"], "priv-102");
    assert!(
        created
            .as_object()
            .expect("object")
            .contains_key("clientConfig")
    );
    assert_eq!(created["clientConfig"], serde_json::Value::Null);
}

#[tokio::test]
async fn patch_peer_passes_through_and_propagates_404() {
    let (_backend, app) = test_app();

    let (status, patched) = call(
        &app,
        Method::PATCH,
        "/api/wireguard/peers/1",
        Some(json!({ "name": "renamed", "enabled": false, "keepaliveSecs": 15 })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(patched["id"], 1);
    assert_eq!(patched["name"], "renamed");
    assert_eq!(patched["enabled"], false);
    assert_eq!(patched["keepaliveSecs"], 15);
    assert_eq!(patched["tunnelIp"], "10.64.0.2");

    let (status, body) = call(
        &app,
        Method::PATCH,
        "/api/wireguard/peers/999",
        Some(json!({ "enabled": true })),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body, json!({ "error": "not found" }));
}

#[tokio::test]
async fn delete_peer_returns_ok_and_propagates_404() {
    let (_backend, app) = test_app();

    let (status, body) = call(&app, Method::DELETE, "/api/wireguard/peers/1", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, json!({ "ok": true }));

    let (status, body) = call(&app, Method::DELETE, "/api/wireguard/peers/1", None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body, json!({ "error": "not found" }));
}

#[tokio::test]
async fn invalid_peer_id_is_bad_request() {
    let (_backend, app) = test_app();
    let (status, _) = call(
        &app,
        Method::PATCH,
        "/api/wireguard/peers/abc",
        Some(json!({ "enabled": false })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = call(&app, Method::DELETE, "/api/wireguard/peers/abc", None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}
