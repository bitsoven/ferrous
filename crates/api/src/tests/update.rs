use axum::http::{Method, StatusCode};
use serde_json::json;

use super::{call, test_app};
use crate::{ApiError, UpdateView};

#[tokio::test]
async fn update_reports_available_release() {
    let (_backend, app) = test_app();
    let (status, body) = call(&app, Method::GET, "/api/update", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body,
        json!({
            "currentVersion": "0.0.0-test",
            "latestVersion": "0.2.0",
            "updateAvailable": true,
            "releaseUrl": "https://example.test/releases/tag/v0.2.0",
        })
    );
}

#[tokio::test]
async fn update_reports_current_install_up_to_date() {
    let (backend, app) = test_app();
    backend.set_update(UpdateView {
        current_version: "0.2.0".into(),
        latest_version: "0.2.0".into(),
        update_available: false,
        release_url: "https://example.test/releases/tag/v0.2.0".into(),
    });
    let (status, body) = call(&app, Method::GET, "/api/update", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["currentVersion"], "0.2.0");
    assert_eq!(body["latestVersion"], "0.2.0");
    assert_eq!(body["updateAvailable"], false);
}

#[tokio::test]
async fn update_check_failure_is_service_unavailable() {
    let (backend, app) = test_app();
    backend.set_update_error(Some(ApiError::Unavailable("could not reach GitHub".into())));
    let (status, body) = call(&app, Method::GET, "/api/update", None).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        body,
        json!({ "error": "unavailable: could not reach GitHub" })
    );
}
