use axum::http::{Method, StatusCode};
use serde_json::{Value, json};

use super::{call, test_app};

#[tokio::test]
async fn services_catalog_and_global_update_roundtrip() {
    let (_backend, app) = test_app();

    let (status, catalog) = call(&app, Method::GET, "/api/services", None).await;
    assert_eq!(status, StatusCode::OK);
    let catalog = catalog.as_array().expect("catalog array");
    assert!(catalog.len() >= 10);
    let tiktok = catalog
        .iter()
        .find(|service| service["id"] == "tiktok")
        .expect("tiktok in catalog");
    assert_eq!(tiktok["name"], "TikTok");
    assert_eq!(tiktok["category"], "Social");
    assert!(tiktok["domainCount"].as_u64().is_some());
    assert_eq!(tiktok["enabled"], false);
    assert_eq!(tiktok["schedule"], Value::Null);

    let (status, updated) = call(
        &app,
        Method::PUT,
        "/api/services",
        Some(json!({
            "enabled": [
                { "id": "tiktok", "schedule": { "daysMask": 31, "startMinute": 540, "endMinute": 1020 } },
                { "id": "discord", "schedule": null }
            ]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let updated = updated.as_array().expect("updated array");
    let tiktok = updated
        .iter()
        .find(|service| service["id"] == "tiktok")
        .expect("tiktok");
    assert_eq!(tiktok["enabled"], true);
    assert_eq!(
        tiktok["schedule"],
        json!({ "daysMask": 31, "startMinute": 540, "endMinute": 1020 })
    );
    let discord = updated
        .iter()
        .find(|service| service["id"] == "discord")
        .expect("discord");
    assert_eq!(discord["enabled"], true);
    assert_eq!(discord["schedule"], Value::Null);
    let youtube = updated
        .iter()
        .find(|service| service["id"] == "youtube")
        .expect("youtube");
    assert_eq!(youtube["enabled"], false);

    let (status, catalog) = call(&app, Method::GET, "/api/services", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(catalog.as_array().map(Vec::len), Some(updated.len()));
    let tiktok = catalog
        .as_array()
        .expect("catalog")
        .iter()
        .find(|service| service["id"] == "tiktok")
        .expect("tiktok");
    assert_eq!(tiktok["enabled"], true);

    // An explicit always-on schedule is reported as null (24/7).
    let (status, normalized) = call(
        &app,
        Method::PUT,
        "/api/services",
        Some(json!({
            "enabled": [
                { "id": "youtube", "schedule": { "daysMask": 127, "startMinute": 0, "endMinute": 1440 } }
            ]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let array = normalized.as_array().expect("array");
    let youtube = array
        .iter()
        .find(|service| service["id"] == "youtube")
        .expect("youtube");
    assert_eq!(youtube["enabled"], true);
    assert_eq!(youtube["schedule"], Value::Null);
    let tiktok = array
        .iter()
        .find(|service| service["id"] == "tiktok")
        .expect("tiktok");
    assert_eq!(tiktok["enabled"], false);
}

#[tokio::test]
async fn global_update_rejects_unknown_and_duplicate_services() {
    let (_backend, app) = test_app();

    let (status, _) = call(
        &app,
        Method::PUT,
        "/api/services",
        Some(json!({ "enabled": [{ "id": "not-a-service", "schedule": null }] })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, _) = call(
        &app,
        Method::PUT,
        "/api/services",
        Some(json!({
            "enabled": [
                { "id": "tiktok", "schedule": null },
                { "id": "tiktok", "schedule": null }
            ]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, _) = call(
        &app,
        Method::PUT,
        "/api/services",
        Some(json!({ "enabled": "tiktok" })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "malformed enabled list");
}

#[tokio::test]
async fn global_update_rejects_invalid_schedules() {
    let (_backend, app) = test_app();
    let bad_schedules = [
        json!({ "daysMask": 0, "startMinute": 0, "endMinute": 60 }),
        json!({ "daysMask": 128, "startMinute": 0, "endMinute": 60 }),
        json!({ "daysMask": 127, "startMinute": 60, "endMinute": 60 }),
        json!({ "daysMask": 127, "startMinute": 1440, "endMinute": 60 }),
        json!({ "daysMask": 127, "startMinute": 60, "endMinute": 0 }),
        json!({ "daysMask": 127, "startMinute": 60, "endMinute": 1441 }),
        json!({ "daysMask": 127, "startMinute": -1, "endMinute": 60 }),
    ];
    for schedule in bad_schedules {
        let (status, body) = call(
            &app,
            Method::PUT,
            "/api/services",
            Some(json!({
                "enabled": [{ "id": "tiktok", "schedule": schedule }]
            })),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{schedule}");
        assert!(body["error"].as_str().is_some());
    }

    // Failed updates must not alter the stored set.
    let (status, catalog) = call(&app, Method::GET, "/api/services", None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        catalog
            .as_array()
            .expect("catalog")
            .iter()
            .all(|service| service["enabled"] == false)
    );
}

#[tokio::test]
async fn client_services_override_roundtrip() {
    let (_backend, app) = test_app();

    let (status, client) = call(
        &app,
        Method::PUT,
        "/api/clients/1/services",
        Some(json!({ "override": true, "serviceIds": ["tiktok", "discord"] })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(client["id"], 1);
    assert_eq!(client["servicesOverride"], true);
    assert_eq!(client["serviceIds"], json!(["tiktok", "discord"]));
    assert_eq!(client["quotas"].as_array().map(Vec::len), Some(1));

    let (status, clients) = call(&app, Method::GET, "/api/clients", None).await;
    assert_eq!(status, StatusCode::OK);
    let listed = &clients.as_array().expect("clients")[0];
    assert_eq!(listed["servicesOverride"], true);
    assert_eq!(listed["serviceIds"], json!(["tiktok", "discord"]));

    // Turning the override off restores global inheritance and clears ids.
    let (status, client) = call(
        &app,
        Method::PUT,
        "/api/clients/1/services",
        Some(json!({ "override": false, "serviceIds": ["tiktok"] })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(client["servicesOverride"], false);
    assert_eq!(client["serviceIds"], json!([]));

    let (status, client) = call(
        &app,
        Method::PUT,
        "/api/clients/1/services",
        Some(json!({ "override": true, "serviceIds": [] })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(client["servicesOverride"], true);
    assert_eq!(client["serviceIds"], json!([]));
}

#[tokio::test]
async fn client_services_rejects_unknown_client_and_service() {
    let (_backend, app) = test_app();

    let (status, body) = call(
        &app,
        Method::PUT,
        "/api/clients/999/services",
        Some(json!({ "override": true, "serviceIds": ["tiktok"] })),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body, json!({ "error": "not found" }));

    let (status, body) = call(
        &app,
        Method::PUT,
        "/api/clients/1/services",
        Some(json!({ "override": true, "serviceIds": ["not-a-service"] })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body["error"].as_str().is_some());

    let (status, _) = call(
        &app,
        Method::PUT,
        "/api/clients/1/services",
        Some(json!({ "serviceIds": [] })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "override is required");
}

#[tokio::test]
async fn client_crud_reflects_service_fields() {
    let (_backend, app) = test_app();
    let (status, created) = call(
        &app,
        Method::POST,
        "/api/clients",
        Some(json!({ "name": "phone", "ip": "10.0.0.7", "listIds": [] })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(created["servicesOverride"], false);
    assert_eq!(created["serviceIds"], json!([]));
}
