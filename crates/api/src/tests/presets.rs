use axum::http::{Method, StatusCode};

use super::{call, test_app};

#[tokio::test]
async fn presets_endpoint_returns_complete_entries() {
    let (_backend, app) = test_app();

    let (status, presets) = call(&app, Method::GET, "/api/presets", None).await;
    assert_eq!(status, StatusCode::OK);
    let presets = presets.as_array().expect("presets array");
    assert!(!presets.is_empty());

    for preset in presets {
        for field in ["id", "name", "description", "category", "url", "format"] {
            assert!(
                preset[field]
                    .as_str()
                    .is_some_and(|value| !value.trim().is_empty()),
                "preset `{preset}` has an empty {field}"
            );
        }
        assert!(
            preset["url"]
                .as_str()
                .is_some_and(|url| url.starts_with("https://"))
        );
        assert!(
            ["auto", "hosts", "adblock", "plain"]
                .contains(&preset["format"].as_str().unwrap_or("")),
            "unexpected format {}",
            preset["format"]
        );
    }
}
