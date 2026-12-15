use axum::http::{Method, StatusCode};
use serde_json::{Value, json};

use super::{call, test_app};

#[tokio::test]
async fn rules_list_and_create_roundtrip() {
    let (_backend, app) = test_app();

    let (status, rules) = call(&app, Method::GET, "/api/rules", None).await;
    assert_eq!(status, StatusCode::OK);
    let rules = rules.as_array().expect("rules array");
    assert_eq!(rules.len(), 2);
    assert_eq!(rules[0]["text"], "||ads.example^");
    assert_eq!(rules[0]["kind"], "block");
    assert_eq!(rules[0]["enabled"], true);
    assert!(rules[0]["createdUnix"].as_i64().is_some());
    assert_eq!(rules[1]["kind"], "allow");

    let (status, created) = call(
        &app,
        Method::POST,
        "/api/rules",
        Some(json!({ "text": "  ||tracker.example^  " })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(created["text"], "||tracker.example^", "text is trimmed");
    assert_eq!(created["kind"], "block");
    assert_eq!(created["enabled"], true);
    let id = created["id"].as_i64().expect("id");

    let (status, disabled) = call(
        &app,
        Method::POST,
        "/api/rules",
        Some(json!({ "text": "@@||allowed.example^", "enabled": false })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(disabled["enabled"], false);
    assert_eq!(disabled["kind"], "allow");

    let (status, rules) = call(&app, Method::GET, "/api/rules", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(rules.as_array().map(Vec::len), Some(4));
    assert!(
        rules
            .as_array()
            .expect("rules")
            .iter()
            .any(|rule| rule["id"] == id)
    );
}

#[tokio::test]
async fn create_rejects_invalid_and_duplicate_rules() {
    let (_backend, app) = test_app();

    for body in [
        json!({ "text": "" }),
        json!({ "text": "   " }),
        json!({ "text": "||x.example^$unknown" }),
        json!({}),
    ] {
        let (status, response) = call(&app, Method::POST, "/api/rules", Some(body)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{response}");
        assert!(response["error"].as_str().is_some());
    }

    let (status, response) = call(
        &app,
        Method::POST,
        "/api/rules",
        Some(json!({ "text": "||ads.example^" })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(response["error"].as_str().is_some());

    // A duplicate that differs only by whitespace is still a duplicate.
    let (status, _) = call(
        &app,
        Method::POST,
        "/api/rules",
        Some(json!({ "text": "  ||ads.example^  " })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
}

#[tokio::test]
async fn patch_and_delete_rules() {
    let (_backend, app) = test_app();

    let (status, updated) = call(
        &app,
        Method::PATCH,
        "/api/rules/1",
        Some(json!({ "enabled": false, "text": "@@||ads.example^" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(updated["enabled"], false);
    assert_eq!(updated["text"], "@@||ads.example^");
    assert_eq!(updated["kind"], "allow");

    let (status, _) = call(
        &app,
        Method::PATCH,
        "/api/rules/1",
        Some(json!({ "text": "@@||ok.ads.example^" })),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::CONFLICT,
        "renaming onto the other seeded rule conflicts"
    );

    let (status, response) = call(
        &app,
        Method::PATCH,
        "/api/rules/999",
        Some(json!({ "enabled": true })),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(response, json!({ "error": "not found" }));

    let (status, _) = call(
        &app,
        Method::PATCH,
        "/api/rules/1",
        Some(json!({ "text": "not a hostname" })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, response) = call(&app, Method::DELETE, "/api/rules/1", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(response, json!({ "ok": true }));

    let (status, _) = call(&app, Method::DELETE, "/api/rules/1", None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let (status, rules) = call(&app, Method::GET, "/api/rules", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(rules.as_array().map(Vec::len), Some(1));

    let (status, _) = call(&app, Method::PATCH, "/api/rules/2", Some(Value::Null)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "body is required");
}
