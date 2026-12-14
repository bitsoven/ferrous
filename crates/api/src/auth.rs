use axum::{
    extract::{Request, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};

use crate::{error::error_response, server::AppState};

pub(crate) const SESSION_COOKIE: &str = "ferrous_session";

/// Extracts the session token from the `Cookie` header(s), if any.
pub(crate) fn session_token(headers: &HeaderMap) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(cookie::Cookie::split_parse)
        .filter_map(Result::ok)
        .find(|cookie| cookie.name() == SESSION_COOKIE)
        .map(|cookie| cookie.value().to_owned())
        .filter(|token| !token.is_empty())
}

/// Rejects protected `/api/*` requests unless login is disabled or the request
/// carries a valid bearer token or session cookie.
pub(crate) async fn require_auth(
    State(state): State<AppState>,
    mut request: Request,
    next: Next,
) -> Response {
    if !state.require_login {
        return next.run(request).await;
    }
    if let Some(expected) = state.token.as_deref()
        && bearer_matches(request.headers().get(header::AUTHORIZATION), expected)
    {
        return next.run(request).await;
    }
    if let Some(token) = session_token(request.headers()) {
        match state.backend.session_user(token).await {
            Ok(Some(user)) => {
                if cross_origin_rejected(&request) {
                    tracing::warn!(path = %request.uri().path(), "rejected cross-origin request");
                    return error_response(StatusCode::FORBIDDEN, "cross-origin request rejected");
                }
                request.extensions_mut().insert(user);
                return next.run(request).await;
            }
            Ok(None) => {}
            Err(err) => {
                tracing::warn!(path = %request.uri().path(), "session lookup failed");
                return err.into_response();
            }
        }
    }
    // Log only the path so tokens, cookies or credentials never reach logs.
    tracing::warn!(path = %request.uri().path(), "rejected unauthorized API request");
    error_response(StatusCode::UNAUTHORIZED, "unauthorized")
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

/// Cookie-authenticated state-changing requests must come from the same authority.
fn cross_origin_rejected(request: &Request) -> bool {
    if matches!(
        *request.method(),
        Method::GET | Method::HEAD | Method::OPTIONS
    ) {
        return false;
    }
    let Some(origin) = request
        .headers()
        .get(header::ORIGIN)
        .and_then(|value| value.to_str().ok())
    else {
        return false;
    };
    let Some(host) = request
        .headers()
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
    else {
        return true;
    };
    let (_, rest) = origin.split_once("://").unwrap_or(("", origin));
    let authority = rest.split('/').next().unwrap_or("");
    !authority.eq_ignore_ascii_case(host)
}
