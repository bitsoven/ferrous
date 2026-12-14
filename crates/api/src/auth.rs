use axum::{
    extract::{Request, State},
    http::{HeaderValue, StatusCode, header},
    middleware::Next,
    response::Response,
};

use crate::{error::error_response, server::AppState};

/// Rejects `/api/*` requests that lack the configured bearer token.
pub(crate) async fn require_auth(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Response {
    if let Some(expected) = state.token.as_deref()
        && !bearer_matches(request.headers().get(header::AUTHORIZATION), expected)
    {
        // Log only the path so the token or presented header never reaches logs.
        tracing::warn!(path = %request.uri().path(), "rejected unauthorized API request");
        return error_response(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    next.run(request).await
}

fn bearer_matches(header: Option<&HeaderValue>, expected: &str) -> bool {
    let Some(value) = header.and_then(|value| value.to_str().ok()) else {
        return false;
    };
    let Some((scheme, presented)) = value.split_once(' ') else {
        return false;
    };
    scheme.eq_ignore_ascii_case("bearer") && presented == expected
}
