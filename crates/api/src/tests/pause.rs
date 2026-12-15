use axum::http::{Method, StatusCode};
use serde_json::{Value, json};

use super::{call, test_app};

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs() as i64)
}

#[tokio::test]
async fn timed_household_pause_sets_and_clears_expiry() {
    let (_backend, app) = test_app();
    let before = now_unix();

    let (status, paused) = call(
        &app,
        Method::POST,
        "/api/guardian/pause",
        Some(json!({ "minutes": 30 })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(paused["householdPaused"], true);
    let until = paused["householdPausedUntilUnix"]
        .as_i64()
        .expect("expiry timestamp");
    assert!(until >= before + 30 * 60, "until too early: {until}");
    assert!(until <= now_unix() + 30 * 60, "until too late: {until}");

    let (status, fetched) = call(&app, Method::GET, "/api/guardian", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(fetched["householdPaused"], true);
    assert_eq!(fetched["householdPausedUntilUnix"], until);

    // PATCH without a timer is an indefinite pause and clears the expiry.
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

    let (status, _) = call(
        &app,
        Method::POST,
        "/api/guardian/pause",
        Some(json!({ "minutes": 5 })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, resumed) = call(&app, Method::DELETE, "/api/guardian/pause", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(resumed["householdPaused"], false);
    assert_eq!(resumed["householdPausedUntilUnix"], Value::Null);
}

#[tokio::test]
async fn timed_client_pause_sets_and_clears_expiry() {
    let (_backend, app) = test_app();
    let before = now_unix();

    let (status, paused) = call(
        &app,
        Method::POST,
        "/api/clients/1/pause",
        Some(json!({ "minutes": 15 })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(paused["id"], 1);
    assert_eq!(paused["paused"], true);
    let until = paused["pausedUntilUnix"]
        .as_i64()
        .expect("expiry timestamp");
    assert!(until >= before + 15 * 60, "until too early: {until}");
    assert!(until <= now_unix() + 15 * 60, "until too late: {until}");

    let (status, clients) = call(&app, Method::GET, "/api/clients", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(clients[0]["paused"], true);
    assert_eq!(clients[0]["pausedUntilUnix"], until);

    // PATCH paused=true is an indefinite pause and clears the timer.
    let (status, patched) = call(
        &app,
        Method::PATCH,
        "/api/clients/1",
        Some(json!({ "paused": true })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(patched["paused"], true);
    assert_eq!(patched["pausedUntilUnix"], Value::Null);

    let (status, _) = call(
        &app,
        Method::POST,
        "/api/clients/1/pause",
        Some(json!({ "minutes": 5 })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, resumed) = call(&app, Method::DELETE, "/api/clients/1/pause", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(resumed["id"], 1);
    assert_eq!(resumed["paused"], false);
    assert_eq!(resumed["pausedUntilUnix"], Value::Null);
}

#[tokio::test]
async fn timed_pause_rejects_invalid_minutes_and_unknown_client() {
    let (_backend, app) = test_app();
    let bad_bodies = [
        (json!({ "minutes": 0 }), "zero"),
        (json!({ "minutes": 10_081 }), "too large"),
        (json!({ "minutes": -5 }), "negative"),
        (json!({ "minutes": 1.5 }), "fraction"),
        (json!({ "minutes": "30" }), "string"),
        (json!({}), "missing"),
    ];
    for (uri, label) in [
        ("/api/guardian/pause", "household"),
        ("/api/clients/1/pause", "client"),
    ] {
        for (body, reason) in &bad_bodies {
            let (status, response) = call(&app, Method::POST, uri, Some(body.clone())).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{label} {reason}");
            let error = response["error"].as_str().expect("error string");
            assert!(error.starts_with("invalid: "), "{label} {reason}: {error}");
        }
    }

    for (method, uri, body) in [
        (
            Method::POST,
            "/api/clients/999/pause",
            Some(json!({ "minutes": 5 })),
        ),
        (Method::DELETE, "/api/clients/999/pause", None),
    ] {
        let (status, response) = call(&app, method, uri, body).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{uri}");
        assert_eq!(response, json!({ "error": "not found" }), "{uri}");
    }
}
