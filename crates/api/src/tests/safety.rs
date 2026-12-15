use axum::http::{Method, StatusCode};
use serde_json::{Value, json};

use super::{call, test_app};

#[tokio::test]
async fn rewrite_crud_roundtrip() {
    let (_backend, app) = test_app();

    let (status, empty) = call(&app, Method::GET, "/api/rewrites", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(empty, json!([]));

    let (status, created) = call(
        &app,
        Method::POST,
        "/api/rewrites",
        Some(json!({ "domain": "NAS.Home.LAN.", "answer": "192.168.1.10" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(created["domain"], "nas.home.lan");
    assert_eq!(created["answer"], "192.168.1.10");
    assert_eq!(created["kind"], "A");
    assert!(created["createdUnix"].as_i64().is_some());
    let id = created["id"].as_i64().expect("id");

    // Same domain with another kind is allowed.
    let (status, v6) = call(
        &app,
        Method::POST,
        "/api/rewrites",
        Some(json!({ "domain": "nas.home.lan", "answer": "fd00::1", "kind": "AAAA" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(v6["kind"], "AAAA");
    assert_eq!(v6["answer"], "fd00::1");

    let (status, cname) = call(
        &app,
        Method::POST,
        "/api/rewrites",
        Some(json!({ "domain": "*.home.lan", "answer": "Server.LAN." })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(cname["domain"], "*.home.lan");
    assert_eq!(cname["answer"], "server.lan");
    assert_eq!(cname["kind"], "CNAME");
    let cname_id = cname["id"].as_i64().expect("id");

    let (status, all) = call(&app, Method::GET, "/api/rewrites", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(all.as_array().map(Vec::len), Some(3));

    // PATCH answer re-infers kind when omitted, keeps createdUnix.
    let (status, patched) = call(
        &app,
        Method::PATCH,
        &format!("/api/rewrites/{id}"),
        Some(json!({ "answer": "Foo.Lan." })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(patched["kind"], "CNAME");
    assert_eq!(patched["answer"], "foo.lan");
    assert_eq!(patched["createdUnix"], created["createdUnix"]);

    let (status, patched) = call(
        &app,
        Method::PATCH,
        &format!("/api/rewrites/{cname_id}"),
        Some(json!({ "domain": "*.lan", "kind": "CNAME" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(patched["domain"], "*.lan");
    assert_eq!(patched["answer"], "server.lan");

    let (status, deleted) = call(&app, Method::DELETE, &format!("/api/rewrites/{id}"), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(deleted, json!({ "ok": true }));

    let (status, _) = call(&app, Method::DELETE, &format!("/api/rewrites/{id}"), None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let (status, _) = call(&app, Method::DELETE, "/api/rewrites/not-a-number", None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn rewrite_rejects_invalid_and_duplicate_input() {
    let (_backend, app) = test_app();

    let (status, _) = call(
        &app,
        Method::POST,
        "/api/rewrites",
        Some(json!({ "domain": "nas.home.lan", "answer": "192.168.1.10" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Duplicate (domain, kind).
    let (status, _) = call(
        &app,
        Method::POST,
        "/api/rewrites",
        Some(json!({ "domain": "NAS.home.lan.", "answer": "192.168.1.11", "kind": "A" })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);

    let rejected = [
        json!({ "domain": "bad domain", "answer": "192.168.1.10" }),
        json!({ "domain": "a.*.lan", "answer": "192.168.1.10" }),
        json!({ "domain": "nas.home.lan", "answer": "not-an-ip", "kind": "A" }),
        json!({ "domain": "nas.home.lan", "answer": "192.168.1.10", "kind": "CNAME" }),
        json!({ "domain": "nas.home.lan", "answer": "192.168.1.10", "kind": "MX" }),
        json!({ "answer": "192.168.1.10" }),
    ];
    for body in rejected {
        let (status, _) = call(&app, Method::POST, "/api/rewrites", Some(body)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    let (status, _) = call(
        &app,
        Method::PATCH,
        "/api/rewrites/999",
        Some(json!({ "domain": "x.lan" })),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let (status, _) = call(
        &app,
        Method::PATCH,
        "/api/rewrites/101",
        Some(json!({ "domain": "not valid" })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn safety_settings_roundtrip_and_validation() {
    let (_backend, app) = test_app();

    let (status, view) = call(&app, Method::GET, "/api/safety", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(view, json!({ "safeSearchEnabled": false }));

    let (status, updated) = call(
        &app,
        Method::PUT,
        "/api/safety",
        Some(json!({ "safeSearchEnabled": true })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(updated, json!({ "safeSearchEnabled": true }));

    let (status, view) = call(&app, Method::GET, "/api/safety", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(view, json!({ "safeSearchEnabled": true }));

    for body in [json!({}), json!({ "safeSearchEnabled": "yes" })] {
        let (status, value): (StatusCode, Value) =
            call(&app, Method::PUT, "/api/safety", Some(body)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(value["error"].as_str().is_some());
    }
}
