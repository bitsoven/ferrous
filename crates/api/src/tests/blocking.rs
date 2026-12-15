use axum::http::{Method, StatusCode};
use serde_json::{Value, json};

use super::{call, test_app};

#[tokio::test]
async fn blocking_defaults_and_each_mode_roundtrip() {
    let (_backend, app) = test_app();

    let (status, blocking) = call(&app, Method::GET, "/api/blocking", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        blocking,
        json!({ "mode": "default", "ipv4": Value::Null, "ipv6": Value::Null })
    );

    for mode in ["nxdomain", "refused", "default"] {
        let (status, updated) = call(
            &app,
            Method::PUT,
            "/api/blocking",
            Some(json!({ "mode": mode })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{mode}");
        assert_eq!(updated["mode"], mode);
        assert_eq!(updated["ipv4"], Value::Null);

        let (status, read) = call(&app, Method::GET, "/api/blocking", None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(read["mode"], mode);
    }

    let (status, custom) = call(
        &app,
        Method::PUT,
        "/api/blocking",
        Some(json!({
            "mode": "custom",
            "ipv4": "192.0.2.7",
            "ipv6": "2001:db8::7"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(custom["mode"], "custom");
    assert_eq!(custom["ipv4"], "192.0.2.7");
    assert_eq!(custom["ipv6"], "2001:db8::7");

    let (status, read) = call(&app, Method::GET, "/api/blocking", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(read, custom);
}

#[tokio::test]
async fn blocking_rejects_invalid_modes_and_addresses() {
    let (_backend, app) = test_app();

    let bad = [
        json!({ "mode": "drop" }),
        json!({ "mode": "custom", "ipv4": "192.0.2.7" }),
        json!({ "mode": "custom", "ipv6": "2001:db8::7" }),
        json!({ "mode": "default", "ipv4": "not-an-ip" }),
        json!({ "mode": "default", "ipv6": "192.0.2.7" }),
        json!({}),
    ];
    for body in bad {
        let (status, response) = call(&app, Method::PUT, "/api/blocking", Some(body.clone())).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert!(response["error"].as_str().is_some());
    }

    let (status, read) = call(&app, Method::GET, "/api/blocking", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(read["mode"], "default", "rejected updates change nothing");
}
