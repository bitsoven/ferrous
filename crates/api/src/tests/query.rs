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
        body["topQueried"],
        json!([
            { "key": "ads.example.com", "count": 7 },
            { "key": "example.org", "count": 3 }
        ])
    );
    assert_eq!(
        body["topClients"],
        json!([{ "key": "192.168.1.10", "count": 9 }])
    );
}

#[tokio::test]
async fn querylog_search_is_trimmed_passed_and_filters_case_insensitively() {
    let (backend, app) = test_app();

    let (status, body) = call(&app, Method::GET, "/api/querylog?q=%20ADS.Example%20", None).await;
    assert_eq!(status, StatusCode::OK);
    let last = backend.snapshot().last_query_log.expect("query recorded");
    assert_eq!(last.q.as_deref(), Some("ADS.Example"));
    assert_eq!(body["total"], 1);
    assert_eq!(body["entries"][0]["name"], "ads.example.com");

    // Client IP and reason are searchable too.
    let (status, body) = call(&app, Method::GET, "/api/querylog?q=192.168.1.11", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["total"], 1);
    assert_eq!(body["entries"][0]["name"], "example.org");

    let (status, body) = call(&app, Method::GET, "/api/querylog?q=BLOCKLIST", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["total"], 1);
    assert_eq!(body["entries"][0]["name"], "ads.example.com");

    // Blank search means no filter.
    let (status, body) = call(&app, Method::GET, "/api/querylog?q=%20%20", None).await;
    assert_eq!(status, StatusCode::OK);
    let last = backend.snapshot().last_query_log.expect("query recorded");
    assert_eq!(last.q, None);
    assert_eq!(body["total"], 2);

    // Bound on search length.
    let too_long = "a".repeat(201);
    let (status, response) = call(
        &app,
        Method::GET,
        &format!("/api/querylog?q={too_long}"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let error = response["error"].as_str().expect("error string");
    assert!(error.starts_with("invalid: "), "unexpected error: {error}");

    let max_len = "a".repeat(200);
    let (status, _) = call(
        &app,
        Method::GET,
        &format!("/api/querylog?q={max_len}"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn querylog_settings_default_and_update_roundtrip() {
    let (_backend, app) = test_app();

    let (status, body) = call(&app, Method::GET, "/api/querylog/settings", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body,
        json!({ "retentionDays": 7, "anonymizeClients": false })
    );

    let (status, updated) = call(
        &app,
        Method::PUT,
        "/api/querylog/settings",
        Some(json!({ "retentionDays": 30, "anonymizeClients": true })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        updated,
        json!({ "retentionDays": 30, "anonymizeClients": true })
    );

    let (status, body) = call(&app, Method::GET, "/api/querylog/settings", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body,
        json!({ "retentionDays": 30, "anonymizeClients": true })
    );

    for days in [1, 365] {
        let (status, _) = call(
            &app,
            Method::PUT,
            "/api/querylog/settings",
            Some(json!({ "retentionDays": days, "anonymizeClients": false })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "days {days}");
    }
}

#[tokio::test]
async fn querylog_settings_rejects_invalid_input() {
    let (_backend, app) = test_app();
    let cases = [
        (
            json!({ "retentionDays": 0, "anonymizeClients": false }),
            "zero",
        ),
        (
            json!({ "retentionDays": 366, "anonymizeClients": false }),
            "too large",
        ),
        (
            json!({ "retentionDays": -1, "anonymizeClients": false }),
            "negative",
        ),
        (
            json!({ "retentionDays": 7, "anonymizeClients": "yes" }),
            "non-bool",
        ),
        (
            json!({ "retentionDays": 7, "anonymizeClients": 1 }),
            "numeric bool",
        ),
        (json!({ "retentionDays": 7 }), "missing bool"),
        (json!({ "anonymizeClients": true }), "missing days"),
        (json!({}), "empty"),
    ];
    for (body, label) in cases {
        let (status, response) =
            call(&app, Method::PUT, "/api/querylog/settings", Some(body)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{label}");
        let error = response["error"].as_str().expect("error string");
        assert!(error.starts_with("invalid: "), "{label}: {error}");
    }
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
