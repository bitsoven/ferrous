use std::sync::Arc;

use axum::{
    Router,
    body::{Body, to_bytes},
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
