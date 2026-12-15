use std::net::{Ipv4Addr, Ipv6Addr};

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
    let require_login = match state.auth_required().await {
        Ok(required) => required,
        Err(err) => return err.into_response(),
    };
    if !require_login {
        if !loopback_host(request.headers()) {
            tracing::warn!(
                path = %request.uri().path(),
                "rejected non-loopback Host on open admin API"
            );
            return error_response(StatusCode::FORBIDDEN, "loopback Host required");
        }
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
                if cross_origin_rejected(request.method(), request.headers()) {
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

/// Open mode is loopback-only: a rebinding DNS name reaches 127.0.0.1 with a
/// foreign `Host`, so only loopback authorities are accepted.
fn loopback_host(headers: &HeaderMap) -> bool {
    let Some(value) = headers
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
    else {
        return false;
    };
    is_loopback_authority(value)
}

pub(crate) fn is_loopback_authority(authority: &str) -> bool {
    if authority.is_empty() || authority.bytes().any(|b| b.is_ascii_whitespace()) {
        return false;
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let Some((inside, suffix)) = rest.split_once(']') else {
            return false;
        };
        let Ok(address) = inside.parse::<Ipv6Addr>() else {
            return false;
        };
        if !address.is_loopback() {
            return false;
        }
        return suffix.is_empty() || valid_port_suffix(suffix);
    }
    let (name, suffix) = match authority.split_once(':') {
        Some((name, port)) => {
            if name.contains(':') || port.contains(':') {
                return false;
            }
            (name, Some(port))
        }
        None => (authority, None),
    };
    if let Some(port) = suffix
        && !valid_port(port)
    {
        return false;
    }
    if name.eq_ignore_ascii_case("localhost") {
        return true;
    }
    name.parse::<Ipv4Addr>()
        .is_ok_and(|address| address.octets()[0] == 127)
}

fn valid_port_suffix(suffix: &str) -> bool {
    suffix.strip_prefix(':').is_some_and(valid_port)
}

fn valid_port(port: &str) -> bool {
    !port.is_empty()
        && port.len() <= 5
        && port.bytes().all(|b| b.is_ascii_digit())
        && port.parse::<u16>().is_ok()
}

/// Cookie-authenticated state-changing requests must come from the same authority.
pub(crate) fn cross_origin_rejected(method: &Method, headers: &HeaderMap) -> bool {
    if matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS) {
        return false;
    }
    let Some(origin) = headers
        .get(header::ORIGIN)
        .and_then(|value| value.to_str().ok())
    else {
        return false;
    };
    let Some(host) = headers
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
    else {
        return true;
    };
    let (_, rest) = origin.split_once("://").unwrap_or(("", origin));
    let authority = rest.split('/').next().unwrap_or("");
    !authority.eq_ignore_ascii_case(host)
}

#[cfg(test)]
mod tests {
    use super::is_loopback_authority;

    #[test]
    fn loopback_authority_accepts_only_loopback_hosts() {
        for good in [
            "localhost",
            "localhost:5301",
            "LOCALHOST:80",
            "127.0.0.1",
            "127.0.0.1:5301",
            "127.8.9.10",
            "[::1]",
            "[::1]:5301",
            "[0:0:0:0:0:0:0:1]",
        ] {
            assert!(is_loopback_authority(good), "expected loopback: {good}");
        }
        for bad in [
            "",
            "evil.example",
            "localhost.evil.example",
            "evil.example:5301",
            "127.0.0.1.evil.example",
            "128.0.0.1",
            "10.0.0.1",
            "[::2]",
            "::1",
            "localhost:",
            "localhost:abc",
            "localhost:70000",
            "127.0.0.1:80:90",
            "[::1",
            "local host",
            "localhost:5301/",
        ] {
            assert!(!is_loopback_authority(bad), "expected reject: {bad}");
        }
    }
}
