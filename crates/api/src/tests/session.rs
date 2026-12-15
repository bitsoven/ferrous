use std::{net::SocketAddr, sync::Arc};

use axum::{
    Router,
    body::{Body, to_bytes},
    extract::ConnectInfo,
    http::{Method, Request, StatusCode, header},
};
use serde_json::{Value, json};

use super::{
    FakeBackend,
    fake::auth::{SESSION_TOKEN, USER_ID, USERNAME},
    raw, send,
};
use crate::{ApiConfig, router};

const COOKIE: &str = "ferrous_session=tok-123";

fn build_app(require_login: bool, token: Option<&str>) -> (Arc<FakeBackend>, Router) {
    let backend = FakeBackend::new();
    let app = router(
        backend.clone(),
        ApiConfig {
            token: token.map(str::to_owned),
            require_login,
            cookie_secure: false,
            ui_dir: None,
        },
    );
    (backend, app)
}

fn request(
    method: Method,
    uri: &str,
    body: Option<Value>,
    headers: &[(&str, &str)],
) -> Request<Body> {
    let mut builder = Request::builder().method(method).uri(uri);
    if !headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("host"))
    {
        builder = builder.header(header::HOST, "localhost");
    }
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    let body = match body {
        Some(value) => {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
            Body::from(value.to_string())
        }
        None => Body::empty(),
    };
    builder.body(body).expect("request builds")
}

async fn set_cookie(app: &Router, request: Request<Body>) -> (StatusCode, String) {
    let response = raw(app, request).await;
    let status = response.status();
    let cookie = response
        .headers()
        .get(header::SET_COOKIE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    let _ = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body collects");
    (status, cookie)
}

#[tokio::test]
async fn login_sets_session_cookie_and_failures_are_generic() {
    let (_backend, app) = build_app(true, None);
    let login = request(
        Method::POST,
        "/api/auth/login",
        Some(json!({ "username": "admin", "password": "secret" })),
        &[],
    );
    let (status, cookie) = set_cookie(&app, login).await;
    assert_eq!(status, StatusCode::OK);
    for part in [
        "ferrous_session=tok-123",
        "HttpOnly",
        "SameSite=Strict",
        "Path=/",
        "Max-Age=",
    ] {
        assert!(cookie.contains(part), "missing {part:?} in {cookie:?}");
    }
    assert!(!cookie.to_ascii_lowercase().contains("secure"));

    let failures = [
        json!({ "username": "admin", "password": "wrong" }),
        json!({ "username": "nobody", "password": "secret" }),
    ];
    for payload in failures {
        let (status, body) = send(
            &app,
            request(Method::POST, "/api/auth/login", Some(payload), &[]),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(body, json!({ "error": "unauthorized" }));
    }
}

#[tokio::test]
async fn session_endpoint_reports_state() {
    let (_backend, app_required) = build_app(true, None);
    let (status, body) = send(
        &app_required,
        request(Method::GET, "/api/auth/session", None, &[]),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body,
        json!({ "authenticated": false, "authRequired": true, "user": null })
    );

    let (status, body) = send(
        &app_required,
        request(
            Method::GET,
            "/api/auth/session",
            None,
            &[("cookie", COOKIE)],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body,
        json!({
            "authenticated": true,
            "authRequired": true,
            "user": { "id": 1, "username": "admin" }
        })
    );

    let (_backend, open) = build_app(false, None);
    let (status, body) = send(&open, request(Method::GET, "/api/auth/session", None, &[])).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body,
        json!({ "authenticated": false, "authRequired": false, "user": null })
    );
}

#[tokio::test]
async fn protected_endpoint_accepts_cookie_bearer_or_open_mode() {
    let (_backend, required) = build_app(true, None);
    let (status, body) = send(&required, request(Method::GET, "/api/status", None, &[])).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body, json!({ "error": "unauthorized" }));

    let (status, _) = send(
        &required,
        request(Method::GET, "/api/status", None, &[("cookie", COOKIE)]),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _) = send(
        &required,
        request(
            Method::GET,
            "/api/status",
            None,
            &[("cookie", "ferrous_session=stale")],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (_backend, with_token) = build_app(true, Some("s3cret"));
    let (status, _) = send(
        &with_token,
        request(
            Method::GET,
            "/api/status",
            None,
            &[("authorization", "Bearer s3cret")],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (_backend, open) = build_app(false, Some("s3cret"));
    let (status, _) = send(&open, request(Method::GET, "/api/status", None, &[])).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn logout_calls_backend_and_clears_cookie() {
    let (backend, app) = build_app(true, None);
    let (status, cookie) = set_cookie(
        &app,
        request(
            Method::POST,
            "/api/auth/logout",
            None,
            &[("cookie", COOKIE)],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(cookie.contains("ferrous_session=;"), "{cookie:?}");
    assert!(cookie.contains("Max-Age=0"), "{cookie:?}");
    assert_eq!(
        backend.snapshot().logout_calls,
        vec![SESSION_TOKEN.to_owned()]
    );

    let (status, body) = send(&app, request(Method::POST, "/api/auth/logout", None, &[])).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, json!({ "ok": true }));
    assert_eq!(backend.snapshot().logout_calls.len(), 1);
}

#[tokio::test]
async fn change_password_requires_session_and_validates() {
    let (backend, with_token) = build_app(true, Some("s3cret"));
    let bearer = [("authorization", "Bearer s3cret")];
    let valid = json!({ "currentPassword": "secret", "newPassword": "newsecret1" });
    let (status, body) = send(
        &with_token,
        request(
            Method::POST,
            "/api/auth/password",
            Some(valid.clone()),
            &bearer,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body, json!({ "error": "unauthorized" }));
    assert!(backend.snapshot().password_changes.is_empty());

    let (backend, app) = build_app(true, None);
    let (status, body) = send(
        &app,
        request(
            Method::POST,
            "/api/auth/password",
            Some(valid),
            &[("cookie", COOKIE)],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, json!({ "ok": true }));
    assert_eq!(
        backend.snapshot().password_changes,
        vec![(USER_ID, "secret".to_owned(), "newsecret1".to_owned())]
    );
    assert_eq!(
        backend.snapshot().last_password_change_token.as_deref(),
        Some("tok-123")
    );

    let short = json!({ "currentPassword": "newsecret1", "newPassword": "short" });
    let (status, _) = send(
        &app,
        request(
            Method::POST,
            "/api/auth/password",
            Some(short),
            &[("cookie", COOKIE)],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let wrong = json!({ "currentPassword": "nope", "newPassword": "another-secret" });
    let (status, body) = send(
        &app,
        request(
            Method::POST,
            "/api/auth/password",
            Some(wrong),
            &[("cookie", COOKIE)],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body, json!({ "error": "unauthorized" }));

    let (status, body) = send(
        &app,
        request(
            Method::POST,
            "/api/auth/login",
            Some(json!({ "username": USERNAME, "password": "newsecret1" })),
            &[],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["user"]["username"], USERNAME);
}

#[tokio::test]
async fn csrf_checks_cookie_requests_but_exempts_bearer() {
    let (_backend, app) = build_app(true, None);
    let new_list = json!({ "url": "https://example.net/a" });
    let evil = [
        ("cookie", COOKIE),
        ("host", "127.0.0.1:5301"),
        ("origin", "https://evil.example"),
    ];
    let (status, body) = send(
        &app,
        request(Method::POST, "/api/lists", Some(new_list.clone()), &evil),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body, json!({ "error": "cross-origin request rejected" }));

    let same_origin = [
        ("cookie", COOKIE),
        ("host", "127.0.0.1:5301"),
        ("origin", "http://127.0.0.1:5301"),
    ];
    let (status, _) = send(
        &app,
        request(
            Method::POST,
            "/api/lists",
            Some(new_list.clone()),
            &same_origin,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let no_origin = [("cookie", COOKIE), ("host", "127.0.0.1:5301")];
    let (status, _) = send(
        &app,
        request(
            Method::POST,
            "/api/lists",
            Some(json!({ "url": "https://example.net/b" })),
            &no_origin,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (_backend, token_app) = build_app(true, Some("s3cret"));
    let bearer_evil = [
        ("authorization", "Bearer s3cret"),
        ("host", "127.0.0.1:5301"),
        ("origin", "https://evil.example"),
    ];
    let (status, _) = send(
        &token_app,
        request(
            Method::POST,
            "/api/lists",
            Some(new_list.clone()),
            &bearer_evil,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}

fn with_peer(mut request: Request<Body>, peer: &str) -> Request<Body> {
    let addr: SocketAddr = peer.parse().expect("socket addr");
    request.extensions_mut().insert(ConnectInfo(addr));
    request
}

#[tokio::test]
async fn open_mode_rejects_non_loopback_host_and_accepts_loopback() {
    let (_backend, app) = build_app(false, None);
    for host in [
        "evil.example",
        "localhost.evil.example",
        "128.0.0.1:5301",
        "localhost:bad",
    ] {
        let (status, body) = send(
            &app,
            request(Method::GET, "/api/status", None, &[("host", host)]),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{host}");
        assert_eq!(body, json!({ "error": "loopback Host required" }), "{host}");
    }
    for host in [
        "localhost",
        "localhost:5301",
        "127.0.0.1",
        "127.0.0.1:5301",
        "[::1]:5301",
    ] {
        let (status, _) = send(
            &app,
            request(Method::GET, "/api/status", None, &[("host", host)]),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{host}");
    }
    let missing = Request::builder()
        .method(Method::GET)
        .uri("/api/status")
        .body(Body::empty())
        .expect("request builds");
    let (status, body) = send(&app, missing).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body, json!({ "error": "loopback Host required" }));
}

#[tokio::test]
async fn open_mode_turns_on_auth_once_backend_reports_a_user() {
    let (backend, app) = build_app(false, None);
    let (status, _) = send(&app, request(Method::GET, "/api/status", None, &[])).await;
    assert_eq!(status, StatusCode::OK);

    backend.set_has_users(true);
    let (status, body) = send(&app, request(Method::GET, "/api/status", None, &[])).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body, json!({ "error": "unauthorized" }));
    let (status, body) = send(&app, request(Method::GET, "/api/auth/session", None, &[])).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body,
        json!({ "authenticated": false, "authRequired": true, "user": null })
    );
}

#[tokio::test]
async fn login_rejects_overlong_credentials() {
    let (_backend, app) = build_app(true, None);
    let long_username = "a".repeat(65);
    let (status, body) = send(
        &app,
        request(
            Method::POST,
            "/api/auth/login",
            Some(json!({ "username": long_username, "password": "secret" })),
            &[],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(
        body["error"]
            .as_str()
            .is_some_and(|error| error.starts_with("invalid: "))
    );

    let long_password = "p".repeat(129);
    let (status, body) = send(
        &app,
        request(
            Method::POST,
            "/api/auth/login",
            Some(json!({ "username": "admin", "password": long_password })),
            &[],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(
        body["error"]
            .as_str()
            .is_some_and(|error| error.starts_with("invalid: "))
    );

    let max_password = "p".repeat(128);
    let (status, _) = send(
        &app,
        request(
            Method::POST,
            "/api/auth/login",
            Some(json!({ "username": "admin", "password": max_password })),
            &[],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn login_throttles_repeated_failures_with_retry_after() {
    let (_backend, app) = build_app(true, None);
    let peer = "10.0.0.9:1234";
    for attempt in 0..5 {
        let (status, body) = send(
            &app,
            with_peer(
                request(
                    Method::POST,
                    "/api/auth/login",
                    Some(json!({ "username": "admin", "password": "wrong" })),
                    &[],
                ),
                peer,
            ),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "attempt {attempt}");
        assert_eq!(body, json!({ "error": "unauthorized" }));
    }
    let response = raw(
        &app,
        with_peer(
            request(
                Method::POST,
                "/api/auth/login",
                Some(json!({ "username": "admin", "password": "secret" })),
                &[],
            ),
            peer,
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    let retry_after = response
        .headers()
        .get(header::RETRY_AFTER)
        .and_then(|value| value.to_str().ok())
        .expect("retry-after header");
    assert!(retry_after.parse::<u64>().expect("seconds") > 0);
    let bytes = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body collects");
    let body: Value = serde_json::from_slice(&bytes).expect("json body");
    assert!(
        body["error"]
            .as_str()
            .is_some_and(|error| error.contains("too many requests"))
    );

    // Another client IP has its own bucket.
    let (status, _) = send(
        &app,
        with_peer(
            request(
                Method::POST,
                "/api/auth/login",
                Some(json!({ "username": "admin", "password": "secret" })),
                &[],
            ),
            "10.0.0.10:1234",
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn secure_cookie_config_marks_session_and_cleared_cookies() {
    let backend = FakeBackend::new();
    let app = router(
        backend,
        ApiConfig {
            token: None,
            require_login: true,
            cookie_secure: true,
            ui_dir: None,
        },
    );
    let (status, cookie) = set_cookie(
        &app,
        request(
            Method::POST,
            "/api/auth/login",
            Some(json!({ "username": "admin", "password": "secret" })),
            &[],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(cookie.contains("Secure"), "{cookie:?}");
    let (status, cleared) = set_cookie(
        &app,
        request(
            Method::POST,
            "/api/auth/logout",
            None,
            &[("cookie", COOKIE)],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(cleared.contains("Secure"), "{cleared:?}");
}

#[tokio::test]
async fn logout_and_login_reject_cross_origin_requests() {
    let (backend, app) = build_app(true, None);
    let evil = [
        ("cookie", COOKIE),
        ("host", "127.0.0.1:5301"),
        ("origin", "https://evil.example"),
    ];
    let (status, body) = send(&app, request(Method::POST, "/api/auth/logout", None, &evil)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body, json!({ "error": "cross-origin request rejected" }));
    assert!(backend.snapshot().logout_calls.is_empty());

    let same_origin = [
        ("cookie", COOKIE),
        ("host", "127.0.0.1:5301"),
        ("origin", "http://127.0.0.1:5301"),
    ];
    let (status, _) = send(
        &app,
        request(Method::POST, "/api/auth/logout", None, &same_origin),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(backend.snapshot().logout_calls.len(), 1);

    let (status, body) = send(
        &app,
        request(
            Method::POST,
            "/api/auth/login",
            Some(json!({ "username": "admin", "password": "secret" })),
            &[
                ("host", "127.0.0.1:5301"),
                ("origin", "https://evil.example"),
            ],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body, json!({ "error": "cross-origin request rejected" }));
}
