use std::{net::SocketAddr, sync::Arc};

use axum::{
    Router,
    http::{Method, StatusCode},
};
use serde_json::{Value, json};

use super::{FakeBackend, call, call_with_peer, test_app};
use crate::{ApiConfig, router};

fn app_with_token(token: Option<&str>) -> (Arc<FakeBackend>, Router) {
    let backend = FakeBackend::new();
    let app = router(
        backend.clone(),
        ApiConfig {
            token: token.map(str::to_owned),
            require_login: token.is_some(),
            ui_dir: None,
        },
    );
    (backend, app)
}

fn peer(addr: &str) -> SocketAddr {
    addr.parse().expect("socket addr parses")
}

#[tokio::test]
async fn guardian_get_and_patch() {
    let (_backend, app) = test_app();

    let (status, body) = call(&app, Method::GET, "/api/guardian", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body,
        json!({
            "householdPaused": false,
            "householdPausedUntilUnix": null,
            "alertCategories": ["ads", "adult"],
            "alertWebhookConfigured": true,
        })
    );

    let (status, patched) = call(
        &app,
        Method::PATCH,
        "/api/guardian",
        Some(json!({ "householdPaused": true })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(patched["householdPaused"], true);
    assert_eq!(patched["householdPausedUntilUnix"], Value::Null);
    assert_eq!(patched["alertCategories"], json!(["ads", "adult"]));
    assert_eq!(patched["alertWebhookConfigured"], true);

    let (status, body) = call(&app, Method::GET, "/api/guardian", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["householdPaused"], true);
    assert_eq!(body["householdPausedUntilUnix"], Value::Null);
}

#[tokio::test]
async fn quota_crud_roundtrip() {
    let (_backend, app) = test_app();

    let (status, created) = call(
        &app,
        Method::POST,
        "/api/clients/1/quotas",
        Some(json!({ "category": "social", "minutes": 30, "daysMask": 127 })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let id = created["id"].as_i64().expect("quota id");
    assert_eq!(
        created,
        json!({ "id": id, "category": "social", "minutes": 30, "daysMask": 127 })
    );

    let (status, patched) = call(
        &app,
        Method::PATCH,
        &format!("/api/quotas/{id}"),
        Some(json!({ "minutes": 45, "daysMask": 5 })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        patched,
        json!({ "id": id, "category": "social", "minutes": 45, "daysMask": 5 })
    );

    let (status, clients) = call(&app, Method::GET, "/api/clients", None).await;
    assert_eq!(status, StatusCode::OK);
    let quotas = clients[0]["quotas"].as_array().expect("quotas array");
    assert_eq!(quotas.len(), 2);
    assert_eq!(
        quotas[1],
        json!({ "id": id, "category": "social", "minutes": 45, "daysMask": 5 })
    );

    let (status, deleted) = call(&app, Method::DELETE, &format!("/api/quotas/{id}"), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(deleted, json!({ "ok": true }));

    let (status, clients) = call(&app, Method::GET, "/api/clients", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        clients[0]["quotas"].as_array().map(Vec::len),
        Some(1),
        "quota removed"
    );
}

#[tokio::test]
async fn add_quota_rejects_invalid_input() {
    let (_backend, app) = test_app();
    let cases = [
        (
            json!({ "category": "  ", "minutes": 60, "daysMask": 31 }),
            "empty",
        ),
        (
            json!({ "category": "gaming", "minutes": 0, "daysMask": 31 }),
            "min 0",
        ),
        (
            json!({ "category": "gaming", "minutes": 1441, "daysMask": 31 }),
            "minutes high",
        ),
        (
            json!({ "category": "gaming", "minutes": 60, "daysMask": 0 }),
            "mask 0",
        ),
        (
            json!({ "category": "gaming", "minutes": 60, "daysMask": 128 }),
            "mask high",
        ),
    ];
    for (body, label) in cases {
        let (status, response) =
            call(&app, Method::POST, "/api/clients/1/quotas", Some(body)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{label}");
        let error = response["error"].as_str().expect("error string");
        assert!(error.starts_with("invalid: "), "{label}: {error}");
    }
}

#[tokio::test]
async fn patch_quota_rejects_invalid_input() {
    let (_backend, app) = test_app();
    for (body, label) in [
        (json!({ "minutes": 0 }), "minutes 0"),
        (json!({ "minutes": 1441 }), "minutes high"),
        (json!({ "daysMask": 0 }), "mask 0"),
        (json!({ "daysMask": 128 }), "mask high"),
    ] {
        let (status, response) = call(&app, Method::PATCH, "/api/quotas/1", Some(body)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{label}");
        let error = response["error"].as_str().expect("error string");
        assert!(error.starts_with("invalid: "), "{label}: {error}");
    }
}

#[tokio::test]
async fn unknown_quota_or_client_returns_404() {
    let (_backend, app) = test_app();
    let cases: [(Method, &str, Option<Value>); 3] = [
        (
            Method::POST,
            "/api/clients/999/quotas",
            Some(json!({ "category": "gaming", "minutes": 60, "daysMask": 31 })),
        ),
        (
            Method::PATCH,
            "/api/quotas/999",
            Some(json!({ "minutes": 30 })),
        ),
        (Method::DELETE, "/api/quotas/999", None),
    ];
    for (method, uri, body) in cases {
        let (status, response) = call(&app, method, uri, body).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{uri}");
        assert_eq!(response, json!({ "error": "not found" }), "{uri}");
    }
}

#[tokio::test]
async fn time_requests_list_passes_status_and_filters() {
    let (backend, app) = test_app();

    let (status, body) = call(&app, Method::GET, "/api/time-requests", None).await;
    assert_eq!(status, StatusCode::OK);
    let pending = body.as_array().expect("array");
    assert_eq!(pending.len(), 2);
    assert!(pending.iter().all(|request| request["status"] == "pending"));
    assert_eq!(pending[0]["id"], 1);
    assert_eq!(pending[0]["clientId"], 1);
    assert_eq!(pending[0]["clientName"], "laptop");
    assert_eq!(pending[0]["clientIp"], "192.168.1.10");
    assert_eq!(pending[0]["category"], "gaming");
    assert_eq!(pending[0]["minutes"], 30);
    assert_eq!(pending[0]["createdUnix"], 1_700_000_000_i64);
    assert_eq!(pending[0]["decidedUnix"], Value::Null);
    let last = backend.snapshot().last_time_request_query.expect("query");
    assert_eq!(last.status, None);

    let (status, body) = call(
        &app,
        Method::GET,
        "/api/time-requests?status=approved",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let approved = body.as_array().expect("array");
    assert_eq!(approved.len(), 1);
    assert_eq!(approved[0]["id"], 2);
    assert_eq!(approved[0]["status"], "approved");
    assert_eq!(approved[0]["decidedUnix"], 1_700_000_500_i64);
    let last = backend.snapshot().last_time_request_query.expect("query");
    assert_eq!(last.status.as_deref(), Some("approved"));

    let (status, body) = call(&app, Method::GET, "/api/time-requests?status=all", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body.as_array().map(Vec::len), Some(3));
    let last = backend.snapshot().last_time_request_query.expect("query");
    assert_eq!(last.status.as_deref(), Some("all"));
}

#[tokio::test]
async fn approve_and_deny_time_requests() {
    let (_backend, app) = test_app();

    let (status, approved) = call(&app, Method::POST, "/api/time-requests/1/approve", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(approved["id"], 1);
    assert_eq!(approved["status"], "approved");
    assert_eq!(approved["decidedUnix"], 1_700_100_000_i64);

    let (status, denied) = call(&app, Method::POST, "/api/time-requests/3/deny", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(denied["id"], 3);
    assert_eq!(denied["status"], "denied");
    assert_eq!(denied["decidedUnix"], 1_700_100_000_i64);

    for uri in [
        "/api/time-requests/999/approve",
        "/api/time-requests/999/deny",
    ] {
        let (status, response) = call(&app, Method::POST, uri, None).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{uri}");
        assert_eq!(response, json!({ "error": "not found" }), "{uri}");
    }
}

#[tokio::test]
async fn public_time_request_works_without_token_and_uses_peer_ip() {
    let (_backend, app) = app_with_token(Some("s3cret"));

    let (status, created) = call_with_peer(
        &app,
        Method::POST,
        "/api/time-requests",
        Some(json!({ "category": "gaming", "minutes": 30 })),
        Some(peer("10.1.2.3:4567")),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(created["clientId"], 0);
    assert_eq!(created["clientName"], "unknown");
    assert_eq!(created["clientIp"], "10.1.2.3");
    assert_eq!(created["category"], "gaming");
    assert_eq!(created["minutes"], 30);
    assert_eq!(created["status"], "pending");
    assert_eq!(created["decidedUnix"], Value::Null);

    // Known client IP resolves the client identity in the fake backend.
    let (status, known) = call_with_peer(
        &app,
        Method::POST,
        "/api/time-requests",
        Some(json!({ "category": "gaming", "minutes": 15 })),
        Some(peer("192.168.1.10:4000")),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(known["clientId"], 1);
    assert_eq!(known["clientName"], "laptop");
    assert_eq!(known["clientIp"], "192.168.1.10");

    // Listing still requires the bearer token.
    let (status, body) = call(&app, Method::GET, "/api/time-requests", None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body, json!({ "error": "unauthorized" }));
}

#[tokio::test]
async fn public_time_request_rejects_invalid_input() {
    let (_backend, app) = test_app();
    let addr = peer("10.0.0.5:1234");
    let cases = [
        (json!({ "category": "gaming", "minutes": 0 }), "minutes 0"),
        (
            json!({ "category": "gaming", "minutes": 241 }),
            "minutes high",
        ),
        (
            json!({ "category": "gaming", "minutes": 999 }),
            "minutes way high",
        ),
        (
            json!({ "category": "   ", "minutes": 30 }),
            "empty category",
        ),
    ];
    for (body, label) in cases {
        let (status, response) = call_with_peer(
            &app,
            Method::POST,
            "/api/time-requests",
            Some(body),
            Some(addr),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{label}");
        let error = response["error"].as_str().expect("error string");
        assert!(error.starts_with("invalid: "), "{label}: {error}");
    }
}

#[tokio::test]
async fn public_time_request_without_connect_info_returns_api_error() {
    let (_backend, app) = test_app();
    let (status, body) = call_with_peer(
        &app,
        Method::POST,
        "/api/time-requests",
        Some(json!({ "category": "gaming", "minutes": 30 })),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    let error = body["error"].as_str().expect("error string");
    assert!(
        error.starts_with("unavailable: "),
        "unexpected error: {error}"
    );
}
