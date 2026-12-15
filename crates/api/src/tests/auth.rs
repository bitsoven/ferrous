use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode, header},
};
use serde_json::{Value, json};
use tempfile::tempdir;

use super::{FakeBackend, raw, send};
use crate::{ApiConfig, router};

fn protected_app(token: Option<&str>) -> Router {
    let backend = FakeBackend::new();
    router(
        backend,
        ApiConfig {
            token: token.map(str::to_owned),
            require_login: token.is_some(),
            cookie_secure: false,
            ui_dir: None,
        },
    )
}

fn build_request(
    method: Method,
    uri: &str,
    body: Option<Value>,
    auth: Option<&str>,
) -> Request<Body> {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::HOST, "localhost");
    if let Some(auth) = auth {
        builder = builder.header(header::AUTHORIZATION, auth);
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

#[tokio::test]
async fn missing_token_is_rejected() {
    let app = protected_app(Some("s3cret"));
    let (status, body) = send(&app, build_request(Method::GET, "/api/status", None, None)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body, json!({ "error": "unauthorized" }));
}

#[tokio::test]
async fn wrong_token_is_rejected() {
    let app = protected_app(Some("s3cret"));
    for value in [
        "Bearer wrong",
        "Bearer s3cret-extra",
        "Basic s3cret",
        "s3cret",
        "Bearer",
    ] {
        let request = build_request(Method::GET, "/api/status", None, Some(value));
        let (status, body) = send(&app, request).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{value:?}");
        assert_eq!(body, json!({ "error": "unauthorized" }), "{value:?}");
    }
}

#[tokio::test]
async fn correct_token_is_accepted() {
    let app = protected_app(Some("s3cret"));
    let request = build_request(Method::GET, "/api/status", None, Some("Bearer s3cret"));
    let (status, body) = send(&app, request).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["version"], "0.0.0-test");

    // The auth scheme is case-insensitive per RFC 9110.
    let request = build_request(Method::GET, "/api/status", None, Some("bearer s3cret"));
    let (status, _) = send(&app, request).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn every_api_route_requires_token() {
    let app = protected_app(Some("s3cret"));
    let cases = [
        (Method::GET, "/api/status", None),
        (Method::GET, "/api/backup", None),
        (Method::POST, "/api/backup/restore", Some(json!({}))),
        (Method::GET, "/api/dns", None),
        (
            Method::PUT,
            "/api/dns",
            Some(json!({
                "upstreams": ["udp://1.1.1.1:53"],
                "loadBalance": "sequential",
                "fallbackUpstreams": [],
                "perDomainUpstreams": [],
                "privateReverseServers": [],
                "cache": { "enabled": true, "capacity": 10000, "minTtl": 0, "maxTtl": 0 },
                "enableIpv6": true,
                "allowedClients": [],
                "disallowedClients": [],
                "disallowedDomains": [],
                "rateLimit": { "enabled": false, "requestsPerSecond": 100, "burst": 200 },
                "rebindingProtection": { "enabled": false, "allowedDomains": [] }
            })),
        ),
        (Method::GET, "/api/update", None),
        (Method::GET, "/api/devices", None),
        (
            Method::PATCH,
            "/api/devices/mac:aa:bb:cc:dd:ee:ff",
            Some(json!({ "label": "x" })),
        ),
        (Method::GET, "/api/services", None),
        (Method::PUT, "/api/services", Some(json!({ "enabled": [] }))),
        (
            Method::PUT,
            "/api/clients/1/services",
            Some(json!({ "override": false, "serviceIds": [] })),
        ),
        (Method::GET, "/api/lists", None),
        (
            Method::POST,
            "/api/lists",
            Some(json!({ "url": "https://example.net/a" })),
        ),
        (
            Method::PATCH,
            "/api/lists/1",
            Some(json!({ "enabled": false })),
        ),
        (Method::DELETE, "/api/lists/1", None),
        (Method::POST, "/api/lists/1/refresh", None),
        (Method::GET, "/api/clients", None),
        (
            Method::POST,
            "/api/clients",
            Some(json!({ "name": "x", "ip": "10.0.0.2", "listIds": [] })),
        ),
        (
            Method::PATCH,
            "/api/clients/1",
            Some(json!({ "enabled": false })),
        ),
        (Method::DELETE, "/api/clients/1", None),
        (Method::GET, "/api/rules", None),
        (
            Method::POST,
            "/api/rules",
            Some(json!({ "text": "||ads.example^" })),
        ),
        (
            Method::PATCH,
            "/api/rules/1",
            Some(json!({ "enabled": false })),
        ),
        (Method::DELETE, "/api/rules/1", None),
        (Method::GET, "/api/presets", None),
        (Method::GET, "/api/blocking", None),
        (
            Method::PUT,
            "/api/blocking",
            Some(json!({ "mode": "nxdomain" })),
        ),
        (Method::GET, "/api/querylog", None),
        (Method::GET, "/api/querylog/settings", None),
        (
            Method::PUT,
            "/api/querylog/settings",
            Some(json!({ "retentionDays": 7, "anonymizeClients": false })),
        ),
        (Method::GET, "/api/stats", None),
        (Method::GET, "/api/guardian", None),
        (
            Method::PATCH,
            "/api/guardian",
            Some(json!({ "householdPaused": true })),
        ),
        (
            Method::POST,
            "/api/guardian/pause",
            Some(json!({ "minutes": 5 })),
        ),
        (Method::DELETE, "/api/guardian/pause", None),
        (
            Method::POST,
            "/api/clients/1/pause",
            Some(json!({ "minutes": 5 })),
        ),
        (Method::DELETE, "/api/clients/1/pause", None),
        (
            Method::POST,
            "/api/clients/1/quotas",
            Some(json!({ "category": "gaming", "minutes": 60, "daysMask": 31 })),
        ),
        (
            Method::PATCH,
            "/api/quotas/1",
            Some(json!({ "minutes": 30 })),
        ),
        (Method::DELETE, "/api/quotas/1", None),
        (Method::GET, "/api/time-requests", None),
        (Method::POST, "/api/time-requests/1/approve", None),
        (Method::POST, "/api/time-requests/1/deny", None),
        (Method::GET, "/api/wireguard", None),
        (
            Method::PUT,
            "/api/wireguard/settings",
            Some(json!({ "enabled": true })),
        ),
        (
            Method::POST,
            "/api/wireguard/peers",
            Some(json!({ "tunnelIp": "10.64.0.2" })),
        ),
        (
            Method::PATCH,
            "/api/wireguard/peers/1",
            Some(json!({ "enabled": false })),
        ),
        (Method::DELETE, "/api/wireguard/peers/1", None),
        (Method::GET, "/api/dhcp", None),
        (
            Method::PUT,
            "/api/dhcp",
            Some(json!({
                "enabled": false,
                "listen": "0.0.0.0:67",
                "rangeStart": "",
                "rangeEnd": "",
                "subnetMask": "255.255.255.0",
                "gateway": "",
                "leaseTimeSecs": 86400,
                "dnsServers": [],
            })),
        ),
        (Method::GET, "/api/dhcp/leases", None),
        (Method::GET, "/api/dhcp/static-leases", None),
        (
            Method::POST,
            "/api/dhcp/static-leases",
            Some(json!({ "mac": "aa:bb:cc:dd:ee:09", "ip": "192.168.1.30" })),
        ),
        (
            Method::PATCH,
            "/api/dhcp/static-leases/1",
            Some(json!({ "mac": "aa:bb:cc:dd:ee:01", "ip": "192.168.1.20" })),
        ),
        (Method::DELETE, "/api/dhcp/static-leases/1", None),
        (Method::GET, "/api/encryption", None),
        (
            Method::PUT,
            "/api/encryption",
            Some(json!({ "tlsListen": null, "dohListen": null, "dohPath": "/dns-query" })),
        ),
        (
            Method::POST,
            "/api/encryption/certificate",
            Some(json!({ "certPem": "x", "keyPem": "y" })),
        ),
        (
            Method::POST,
            "/api/encryption/certificate/self-signed",
            Some(json!({ "names": ["localhost"] })),
        ),
    ];
    for (method, uri, body) in cases {
        let (status, response) = send(&app, build_request(method, uri, body, None)).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{uri}");
        assert_eq!(response, json!({ "error": "unauthorized" }), "{uri}");
    }
}

#[tokio::test]
async fn absent_token_config_allows_requests_without_header() {
    let app = protected_app(None);
    let (status, body) = send(&app, build_request(Method::GET, "/api/status", None, None)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["version"], "0.0.0-test");

    let request = build_request(Method::GET, "/api/lists", None, Some("Bearer anything"));
    let (status, _) = send(&app, request).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn static_ui_is_served_at_root_without_auth() {
    let dir = tempdir().expect("tempdir");
    std::fs::write(dir.path().join("index.html"), "<h1>Ferrous</h1>").expect("write index");
    std::fs::write(dir.path().join("app.js"), "console.log('ferrous');").expect("write asset");
    let app = router(
        FakeBackend::new(),
        ApiConfig {
            token: Some("s3cret".into()),
            require_login: true,
            cookie_secure: false,
            ui_dir: Some(dir.path().to_path_buf()),
        },
    );

    let response = raw(&app, build_request(Method::GET, "/", None, None)).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[header::CONTENT_TYPE], "text/html");
    let body = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body collects");
    assert_eq!(&body[..], b"<h1>Ferrous</h1>");

    let response = raw(&app, build_request(Method::GET, "/app.js", None, None)).await;
    assert_eq!(response.status(), StatusCode::OK);

    let response = raw(
        &app,
        build_request(Method::GET, "/missing.html", None, None),
    )
    .await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);

    let (status, _) = send(&app, build_request(Method::GET, "/api/status", None, None)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let auth = Some("Bearer s3cret");
    let (status, _) = send(&app, build_request(Method::GET, "/api/status", None, auth)).await;
    assert_eq!(status, StatusCode::OK);
}
