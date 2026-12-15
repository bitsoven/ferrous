use axum::{
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use serde_json::json;

use super::{call, send, test_app};

const KEY: &str = "mac:aa:bb:cc:dd:ee:ff";

#[tokio::test]
async fn list_devices_returns_camel_case_fields() {
    let (_backend, app) = test_app();
    let (status, body) = call(&app, Method::GET, "/api/devices", None).await;
    assert_eq!(status, StatusCode::OK);
    let devices = body.as_array().expect("devices array");
    assert_eq!(devices.len(), 1);
    let device = &devices[0];
    assert_eq!(device["key"], KEY);
    assert_eq!(device["hostname"], "phone");
    assert_eq!(device["ip"], "192.168.1.50");
    assert_eq!(device["mac"], "aa:bb:cc:dd:ee:ff");
    assert_eq!(device["vendor"], "Apple, Inc.");
    assert_eq!(device["deviceType"], "phone");
    assert_eq!(device["typeSource"], "auto");
    assert_eq!(device["online"], true);
    assert_eq!(device["connection"], "lan");
    assert_eq!(device["interface"], "eth0");
    assert_eq!(device["sources"], json!(["dhcp", "dns"]));
    assert_eq!(device["firstSeenUnix"], 1_700_000_000);
    assert_eq!(device["lastSeenUnix"], 1_700_000_100);
    assert_eq!(device["queries24h"], 42);
    assert_eq!(device["leaseExpiresUnix"], 1_700_100_000);
    assert_eq!(device["clientId"], 1);
    assert_eq!(device["clientName"], "laptop");
    assert_eq!(device["label"], serde_json::Value::Null);
    assert!(device.get("device_type").is_none());
}

#[tokio::test]
async fn patch_sets_label_and_type_override() {
    let (_backend, app) = test_app();
    let (status, patched) = call(
        &app,
        Method::PATCH,
        &format!("/api/devices/{KEY}"),
        Some(json!({ "label": "  Kitchen Tablet  ", "deviceType": "tablet" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(patched["label"], "Kitchen Tablet");
    assert_eq!(patched["deviceType"], "tablet");
    assert_eq!(patched["typeSource"], "user");

    // Omitted fields stay unchanged.
    let (status, patched) = call(
        &app,
        Method::PATCH,
        &format!("/api/devices/{KEY}"),
        Some(json!({ "deviceType": "phone" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(patched["label"], "Kitchen Tablet");
    assert_eq!(patched["deviceType"], "phone");
    assert_eq!(patched["typeSource"], "user");

    let (_, list) = call(&app, Method::GET, "/api/devices", None).await;
    assert_eq!(list[0]["label"], "Kitchen Tablet");
    assert_eq!(list[0]["deviceType"], "phone");
}

#[tokio::test]
async fn patch_rejects_invalid_device_type() {
    let (_backend, app) = test_app();
    let (status, body) = call(
        &app,
        Method::PATCH,
        &format!("/api/devices/{KEY}"),
        Some(json!({ "deviceType": "toaster" })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let error = body["error"].as_str().expect("error string");
    assert!(error.starts_with("invalid:"), "unexpected error: {error}");
}

#[tokio::test]
async fn patch_rejects_overlong_label() {
    let (_backend, app) = test_app();
    let label = "x".repeat(81);
    let (status, _body) = call(
        &app,
        Method::PATCH,
        &format!("/api/devices/{KEY}"),
        Some(json!({ "label": label })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn patch_unknown_key_returns_404() {
    let (_backend, app) = test_app();
    let (status, body) = call(
        &app,
        Method::PATCH,
        "/api/devices/mac:00:11:22:33:44:55",
        Some(json!({ "label": "ghost" })),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body, json!({ "error": "not found" }));
}

#[tokio::test]
async fn empty_label_and_type_clear_overrides() {
    let (_backend, app) = test_app();
    let (status, _) = call(
        &app,
        Method::PATCH,
        &format!("/api/devices/{KEY}"),
        Some(json!({ "label": "Office", "deviceType": "laptop" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, cleared) = call(
        &app,
        Method::PATCH,
        &format!("/api/devices/{KEY}"),
        Some(json!({ "label": "   ", "deviceType": "" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(cleared["label"], serde_json::Value::Null);
    assert_eq!(cleared["typeSource"], "auto");
}

#[tokio::test]
async fn patch_rejects_malformed_json() {
    let (_backend, app) = test_app();
    let request = Request::builder()
        .method(Method::PATCH)
        .uri(format!("/api/devices/{KEY}"))
        .header(header::HOST, "localhost")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from("{not json"))
        .expect("request builds");
    let (status, body) = send(&app, request).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body["error"].as_str().is_some());
}
