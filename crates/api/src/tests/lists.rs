use axum::{
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use serde_json::{Value, json};

use super::{call, send, test_app};

#[tokio::test]
async fn status_returns_snapshot() {
    let (_backend, app) = test_app();
    let (status, body) = call(&app, Method::GET, "/api/status", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body,
        json!({
            "version": "0.0.0-test",
            "uptimeSecs": 42,
            "queriesTotal": 100,
            "queriesBlocked": 25,
            "cacheEntries": 3,
            "cacheCapacity": 128,
            "cacheHits": 10,
            "cacheMisses": 4,
            "listCount": 1,
            "clientCount": 1,
        })
    );
}

#[tokio::test]
async fn lists_crud_roundtrip() {
    let (backend, app) = test_app();

    let (status, body) = call(&app, Method::GET, "/api/lists", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body.as_array().map(Vec::len), Some(1));
    assert_eq!(body[0]["id"], 1);
    assert_eq!(body[0]["updatedUnix"], 1_700_000_000_i64);

    let (status, created) = call(
        &app,
        Method::POST,
        "/api/lists",
        Some(json!({
            "url": "https://example.org/block.txt",
            "format": "domains",
            "intervalHours": 12
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let id = created["id"].as_i64().expect("id");
    assert_eq!(created["url"], "https://example.org/block.txt");
    assert_eq!(created["format"], "domains");
    assert_eq!(created["intervalHours"], 12);
    assert_eq!(created["enabled"], true);
    assert_eq!(created["lastError"], Value::Null);
    assert_eq!(created["updatedUnix"], Value::Null);

    let (status, patched) = call(
        &app,
        Method::PATCH,
        &format!("/api/lists/{id}"),
        Some(json!({
            "enabled": false,
            "intervalHours": 6,
            "category": "privacy",
            "action": "allow"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(patched["id"], id);
    assert_eq!(patched["enabled"], false);
    assert_eq!(patched["intervalHours"], 6);
    assert_eq!(patched["category"], "privacy");
    assert_eq!(patched["action"], "allow");

    let (status, refreshed) = call(
        &app,
        Method::POST,
        &format!("/api/lists/{id}/refresh"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(refreshed["id"], id);
    assert_eq!(backend.snapshot().refresh_count, 1);

    let (status, deleted) = call(&app, Method::DELETE, &format!("/api/lists/{id}"), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(deleted, json!({ "ok": true }));

    let (status, body) = call(&app, Method::GET, "/api/lists", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body.as_array().map(Vec::len), Some(1));
    assert_eq!(backend.snapshot().refresh_count, 1);
}

#[tokio::test]
async fn add_list_applies_defaults() {
    let (_backend, app) = test_app();
    let (status, created) = call(
        &app,
        Method::POST,
        "/api/lists",
        Some(json!({ "url": "https://example.net/list" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(created["format"], "hosts");
    assert_eq!(created["intervalHours"], 24);
    assert_eq!(created["category"], "general");
    assert_eq!(created["action"], "block");
}

#[tokio::test]
async fn add_list_rejects_empty_url() {
    let (_backend, app) = test_app();
    let (status, body) = call(
        &app,
        Method::POST,
        "/api/lists",
        Some(json!({ "url": "   " })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body, json!({ "error": "invalid: url must not be empty" }));
}

#[tokio::test]
async fn add_list_rejects_malformed_json() {
    let (_backend, app) = test_app();
    let request = Request::builder()
        .method(Method::POST)
        .uri("/api/lists")
        .header(header::HOST, "localhost")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from("{not json"))
        .expect("request builds");
    let (status, body) = send(&app, request).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let error = body["error"].as_str().expect("error string");
    assert!(error.starts_with("invalid: "), "unexpected error: {error}");
}

#[tokio::test]
async fn unknown_list_returns_404() {
    let (_backend, app) = test_app();
    let cases = [
        (
            Method::PATCH,
            "/api/lists/999",
            Some(json!({ "enabled": true })),
        ),
        (Method::DELETE, "/api/lists/999", None),
        (Method::POST, "/api/lists/999/refresh", None),
    ];
    for (method, uri, body) in cases {
        let (status, response) = call(&app, method, uri, body).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{uri}");
        assert_eq!(response, json!({ "error": "not found" }), "{uri}");
    }
}

#[tokio::test]
async fn patch_list_rejects_zero_interval() {
    let (_backend, app) = test_app();
    let (status, body) = call(
        &app,
        Method::PATCH,
        "/api/lists/1",
        Some(json!({ "intervalHours": 0 })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        body,
        json!({ "error": "invalid: intervalHours must be positive" })
    );
}

#[tokio::test]
async fn non_numeric_list_id_is_invalid() {
    let (_backend, app) = test_app();
    let (status, body) = call(&app, Method::DELETE, "/api/lists/abc", None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let error = body["error"].as_str().expect("error string");
    assert!(error.starts_with("invalid: "), "unexpected error: {error}");
}
