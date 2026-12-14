use axum::{
    body::to_bytes,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde_json::{Value, json};

use crate::ApiError;

async fn render(error: ApiError) -> (StatusCode, Value) {
    let response: Response = error.into_response();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body collects");
    let body = serde_json::from_slice(&bytes).expect("error body is JSON");
    (status, body)
}

#[tokio::test]
async fn api_error_maps_status_and_json_body() {
    let cases = [
        (ApiError::NotFound, StatusCode::NOT_FOUND, "not found"),
        (
            ApiError::Unauthorized,
            StatusCode::UNAUTHORIZED,
            "unauthorized",
        ),
        (
            ApiError::Invalid("bad input".into()),
            StatusCode::BAD_REQUEST,
            "invalid: bad input",
        ),
        (
            ApiError::Conflict("duplicate url".into()),
            StatusCode::CONFLICT,
            "conflict: duplicate url",
        ),
        (
            ApiError::Unavailable("database locked".into()),
            StatusCode::SERVICE_UNAVAILABLE,
            "unavailable: database locked",
        ),
    ];
    for (error, expected_status, expected_message) in cases {
        let (status, body) = render(error).await;
        assert_eq!(status, expected_status);
        assert_eq!(body, json!({ "error": expected_message }));
    }
}
