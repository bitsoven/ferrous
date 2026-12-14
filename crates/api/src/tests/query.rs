use axum::http::{Method, StatusCode};
use serde_json::json;

use super::{call, test_app};

#[tokio::test]
async fn querylog_returns_page_with_defaults() {
    let (backend, app) = test_app();
    let (status, body) = call(&app, Method::GET, "/api/querylog", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["total"], 2);
    assert_eq!(
        body["entries"][0],
        json!({
            "ts": 1_700_000_100_i64,
            "client": "192.168.1.10",
            "name": "ads.example.com",
            "qtype": 1,
            "rcode": 3,
            "blocked": true,
            "latencyUs": 120,
            "category": "ads",
            "reason": "blocklist",
        })
    );
    let last = backend.snapshot().last_query_log.expect("query recorded");
    assert_eq!(last.limit, Some(100));
    assert_eq!(last.offset, Some(0));
    assert_eq!(last.blocked, None);
    assert_eq!(last.client, None);
}

#[tokio::test]
async fn querylog_clamps_limit_and_passes_filters() {
    let (backend, app) = test_app();

    let (status, _) = call(&app, Method::GET, "/api/querylog?limit=99999", None).await;
    assert_eq!(status, StatusCode::OK);
    let last = backend.snapshot().last_query_log.expect("query recorded");
    assert_eq!(last.limit, Some(1000));
    assert_eq!(last.offset, Some(0));

    let (status, _) = call(&app, Method::GET, "/api/querylog?limit=0", None).await;
    assert_eq!(status, StatusCode::OK);
    let last = backend.snapshot().last_query_log.expect("query recorded");
    assert_eq!(last.limit, Some(1));

    let (status, body) = call(
        &app,
        Method::GET,
        "/api/querylog?limit=1&offset=5&blocked=true&client=192.168.1.10",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let last = backend.snapshot().last_query_log.expect("query recorded");
    assert_eq!(last.limit, Some(1));
    assert_eq!(last.offset, Some(5));
    assert_eq!(last.blocked, Some(true));
    assert_eq!(last.client.as_deref(), Some("192.168.1.10"));
    assert_eq!(body["total"], 1);
    assert_eq!(body["entries"].as_array().map(Vec::len), Some(1));
    assert_eq!(body["entries"][0]["name"], "ads.example.com");
    assert_eq!(body["entries"][0]["blocked"], true);
}

#[tokio::test]
async fn querylog_rejects_non_numeric_limit() {
    let (_backend, app) = test_app();
    let (status, body) = call(&app, Method::GET, "/api/querylog?limit=abc", None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let error = body["error"].as_str().expect("error string");
    assert!(error.starts_with("invalid: "), "unexpected error: {error}");
}

#[tokio::test]
async fn stats_returns_view_with_default_days() {
    let (backend, app) = test_app();
    let (status, body) = call(&app, Method::GET, "/api/stats", None).await;
    assert_eq!(status, StatusCode::OK);
    let last = backend.snapshot().last_stats.expect("stats query recorded");
    assert_eq!(last.days, Some(7));
    let days = body["days"].as_array().expect("days array");
    assert_eq!(days.len(), 7);
    assert_eq!(
        days[0],
        json!({ "date": "2026-01-01", "total": 10, "blocked": 2 })
    );
    assert_eq!(
        body["topBlocked"],
        json!([{ "key": "ads.example.com", "count": 7 }])
    );
    assert_eq!(
        body["topClients"],
        json!([{ "key": "192.168.1.10", "count": 9 }])
    );
}

#[tokio::test]
async fn stats_clamps_days() {
    let (backend, app) = test_app();

    let (status, _) = call(&app, Method::GET, "/api/stats?days=9999", None).await;
    assert_eq!(status, StatusCode::OK);
    let last = backend.snapshot().last_stats.expect("stats query recorded");
    assert_eq!(last.days, Some(365));

    let (status, body) = call(&app, Method::GET, "/api/stats?days=0", None).await;
    assert_eq!(status, StatusCode::OK);
    let last = backend.snapshot().last_stats.expect("stats query recorded");
    assert_eq!(last.days, Some(1));
    assert_eq!(body["days"].as_array().map(Vec::len), Some(1));

    let (status, body) = call(&app, Method::GET, "/api/stats?days=30", None).await;
    assert_eq!(status, StatusCode::OK);
    let last = backend.snapshot().last_stats.expect("stats query recorded");
    assert_eq!(last.days, Some(30));
    assert_eq!(body["days"].as_array().map(Vec::len), Some(30));
}

#[tokio::test]
async fn stats_rejects_non_numeric_days() {
    let (_backend, app) = test_app();
    let (status, body) = call(&app, Method::GET, "/api/stats?days=lots", None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let error = body["error"].as_str().expect("error string");
    assert!(error.starts_with("invalid: "), "unexpected error: {error}");
}
