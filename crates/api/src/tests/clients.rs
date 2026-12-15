use axum::http::{Method, StatusCode};
use serde_json::{Value, json};

use super::{call, test_app};

#[tokio::test]
async fn clients_crud_roundtrip() {
    let (_backend, app) = test_app();

    let (status, body) = call(&app, Method::GET, "/api/clients", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body,
        json!([{
            "id": 1,
            "name": "laptop",
            "ip": "192.168.1.10",
            "enabled": true,
            "listIds": [1],
            "paused": false,
            "pausedUntilUnix": null,
            "servicesOverride": false,
            "serviceIds": [],
            "quotas": [{
                "id": 1,
                "category": "gaming",
                "minutes": 60,
                "daysMask": 31,
            }],
        }])
    );

    let (status, created) = call(
        &app,
        Method::POST,
        "/api/clients",
        Some(json!({ "name": "phone", "ip": "10.0.0.7", "listIds": [1] })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let id = created["id"].as_i64().expect("id");
    assert_eq!(created["name"], "phone");
    assert_eq!(created["ip"], "10.0.0.7");
    assert_eq!(created["enabled"], true);
    assert_eq!(created["listIds"], json!([1]));
    assert_eq!(created["paused"], false);
    assert_eq!(created["pausedUntilUnix"], Value::Null);
    assert_eq!(created["servicesOverride"], false);
    assert_eq!(created["serviceIds"], json!([]));
    assert_eq!(created["quotas"], json!([]));

    let (status, patched) = call(
        &app,
        Method::PATCH,
        &format!("/api/clients/{id}"),
        Some(json!({
            "name": "work phone",
            "enabled": false,
            "listIds": [1, 2],
            "paused": true
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(patched["id"], id);
    assert_eq!(patched["name"], "work phone");
    assert_eq!(patched["enabled"], false);
    assert_eq!(patched["listIds"], json!([1, 2]));
    assert_eq!(patched["paused"], true);
    assert_eq!(patched["pausedUntilUnix"], Value::Null);
    assert_eq!(patched["servicesOverride"], false);
    assert_eq!(patched["serviceIds"], json!([]));

    let (status, deleted) = call(&app, Method::DELETE, &format!("/api/clients/{id}"), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(deleted, json!({ "ok": true }));

    let (status, body) = call(&app, Method::GET, "/api/clients", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body.as_array().map(Vec::len), Some(1));
}

#[tokio::test]
async fn add_client_rejects_invalid_ip() {
    let (_backend, app) = test_app();
    for ip in ["", "not-an-ip", "999.1.2.3"] {
        let (status, body) = call(
            &app,
            Method::POST,
            "/api/clients",
            Some(json!({ "name": "bad", "ip": ip, "listIds": [] })),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{ip:?}");
        let error = body["error"].as_str().expect("error string");
        assert!(
            error.starts_with("invalid: invalid ip address"),
            "unexpected error: {error}"
        );
    }
}

#[tokio::test]
async fn add_client_requires_list_ids() {
    let (_backend, app) = test_app();
    let (status, _body) = call(
        &app,
        Method::POST,
        "/api/clients",
        Some(json!({ "name": "no lists", "ip": "10.0.0.8" })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn unknown_client_returns_404() {
    let (_backend, app) = test_app();
    let cases = [
        (
            Method::PATCH,
            "/api/clients/999",
            Some(json!({ "enabled": false })),
        ),
        (Method::DELETE, "/api/clients/999", None),
    ];
    for (method, uri, body) in cases {
        let (status, response) = call(&app, method, uri, body).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{uri}");
        assert_eq!(response, json!({ "error": "not found" }), "{uri}");
    }
}
