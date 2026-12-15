use axum::http::{Method, StatusCode};
use serde_json::{Value, json};

use super::{call, test_app};

fn settings_body() -> Value {
    json!({
        "enabled": true,
        "listen": "0.0.0.0:67",
        "rangeStart": "192.168.1.100",
        "rangeEnd": "192.168.1.200",
        "subnetMask": "255.255.255.0",
        "gateway": "192.168.1.1",
        "leaseTimeSecs": 86400,
        "dnsServers": ["192.168.1.2"],
    })
}

#[tokio::test]
async fn get_dhcp_returns_settings_and_live_state() {
    let (_backend, app) = test_app();
    let (status, body) = call(&app, Method::GET, "/api/dhcp", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body,
        json!({
            "enabled": true,
            "running": true,
            "listen": "0.0.0.0:67",
            "rangeStart": "192.168.1.100",
            "rangeEnd": "192.168.1.200",
            "subnetMask": "255.255.255.0",
            "gateway": "192.168.1.1",
            "leaseTimeSecs": 86400,
            "dnsServers": ["192.168.1.2"],
            "activeLeases": 1,
        })
    );
}

#[tokio::test]
async fn put_dhcp_validates_and_updates_settings() {
    let (backend, app) = test_app();
    let (status, body) = call(
        &app,
        Method::PUT,
        "/api/dhcp",
        Some(json!({
            "enabled": true,
            "listen": "0.0.0.0:6767",
            "rangeStart": "10.0.0.50",
            "rangeEnd": "10.0.0.99",
            "subnetMask": "255.255.255.0",
            "gateway": "10.0.0.1",
            "leaseTimeSecs": 3600,
            "dnsServers": ["10.0.0.2", "10.0.0.3"],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["enabled"], true);
    assert_eq!(body["running"], true);
    assert_eq!(body["listen"], "0.0.0.0:6767");
    assert_eq!(body["rangeStart"], "10.0.0.50");
    assert_eq!(body["leaseTimeSecs"], 3600);
    assert_eq!(body["dnsServers"], json!(["10.0.0.2", "10.0.0.3"]));
    assert_eq!(body["activeLeases"], 1);
    let update = backend
        .snapshot()
        .last_dhcp_update
        .expect("update recorded");
    assert_eq!(update.lease_time_secs, 3600);

    let (status, body) = call(
        &app,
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
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["enabled"], false);
    assert_eq!(body["running"], false);
    assert_eq!(body["rangeStart"], "");
}

#[tokio::test]
async fn put_dhcp_rejects_invalid_settings() {
    let (_backend, app) = test_app();
    let cases = [
        json!({ "listen": "not-an-address" }),
        json!({ "listen": "[::1]:67" }),
        json!({ "listen": "0.0.0.0:0" }),
        json!({ "leaseTimeSecs": 30 }),
        json!({ "leaseTimeSecs": 604_801 }),
        json!({ "subnetMask": "255.0.255.0" }),
        json!({ "subnetMask": "0.0.0.0" }),
        json!({ "rangeStart": "192.168.1.200", "rangeEnd": "192.168.1.100" }),
        json!({ "rangeStart": "10.0.0.10", "rangeEnd": "10.0.0.20" }),
        json!({ "rangeEnd": "192.168.1.300" }),
        json!({ "gateway": "192.168.1.150" }),
        json!({ "dnsServers": ["1.1.1.1", "nope"] }),
        json!({ "enabled": true, "rangeStart": "", "rangeEnd": "", "gateway": "" }),
        json!({ "rangeEnd": "" }),
    ];
    for patch in cases {
        let mut body = settings_body();
        for (key, value) in patch.as_object().expect("object") {
            body[key] = value.clone();
        }
        let (status, response) = call(&app, Method::PUT, "/api/dhcp", Some(body.clone())).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "body: {body} {response}");
        let error = response["error"].as_str().expect("error string");
        assert!(error.starts_with("invalid:"), "{error}");
    }

    // The rejected requests must not have changed the stored settings.
    let (status, body) = call(&app, Method::GET, "/api/dhcp", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["listen"], "0.0.0.0:67");
    assert_eq!(body["leaseTimeSecs"], 86400);
}

#[tokio::test]
async fn leases_are_listed_with_static_flag() {
    let (_backend, app) = test_app();
    let (status, body) = call(&app, Method::GET, "/api/dhcp/leases", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body,
        json!([{
            "mac": "aa:bb:cc:dd:ee:ff",
            "ip": "192.168.1.100",
            "hostname": "phone",
            "expiresUnix": 1_700_100_000,
            "static": false,
        }])
    );
}

#[tokio::test]
async fn static_lease_crud() {
    let (_backend, app) = test_app();
    let (status, listed) = call(&app, Method::GET, "/api/dhcp/static-leases", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(listed.as_array().expect("array").len(), 1);

    let (status, created) = call(
        &app,
        Method::POST,
        "/api/dhcp/static-leases",
        Some(json!({ "mac": "AA-BB-CC-DD-EE-02", "ip": "192.168.1.21", "hostname": " nas " })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(created["mac"], "aa:bb:cc:dd:ee:02");
    assert_eq!(created["ip"], "192.168.1.21");
    assert_eq!(created["hostname"], "nas");
    let id = created["id"].as_i64().expect("id");

    let (status, patched) = call(
        &app,
        Method::PATCH,
        &format!("/api/dhcp/static-leases/{id}"),
        Some(json!({ "mac": "aa:bb:cc:dd:ee:02", "ip": "192.168.1.22" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(patched["ip"], "192.168.1.22");
    assert_eq!(patched["hostname"], Value::Null);

    let (status, body) = call(
        &app,
        Method::DELETE,
        &format!("/api/dhcp/static-leases/{id}"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, json!({ "ok": true }));
    let (status, _) = call(
        &app,
        Method::DELETE,
        &format!("/api/dhcp/static-leases/{id}"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn static_lease_rejects_invalid_input_and_duplicates() {
    let (_backend, app) = test_app();
    for body in [
        json!({ "mac": "nope", "ip": "192.168.1.21" }),
        json!({ "mac": "aa:bb:cc:dd:ee:02", "ip": "not-an-ip" }),
        json!({ "mac": "aa:bb:cc:dd:ee:02", "ip": "0.0.0.0" }),
        json!({ "mac": "01:00:00:00:00:01", "ip": "192.168.1.21" }),
        json!({
            "mac": "aa:bb:cc:dd:ee:02",
            "ip": "192.168.1.21",
            "hostname": "bad name"
        }),
        json!({
            "mac": "aa:bb:cc:dd:ee:02",
            "ip": "192.168.1.21",
            "hostname": "x".repeat(64)
        }),
    ] {
        let (status, _) = call(
            &app,
            Method::POST,
            "/api/dhcp/static-leases",
            Some(body.clone()),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    }

    let duplicate_mac = json!({ "mac": "aa:bb:cc:dd:ee:01", "ip": "192.168.1.30" });
    let (status, _) = call(
        &app,
        Method::POST,
        "/api/dhcp/static-leases",
        Some(duplicate_mac),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);

    let duplicate_ip = json!({ "mac": "aa:bb:cc:dd:ee:03", "ip": "192.168.1.20" });
    let (status, _) = call(
        &app,
        Method::POST,
        "/api/dhcp/static-leases",
        Some(duplicate_ip),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);

    let body = json!({ "mac": "aa:bb:cc:dd:ee:03", "ip": "192.168.1.30" });
    let (status, _) = call(
        &app,
        Method::PATCH,
        "/api/dhcp/static-leases/999",
        Some(body),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let (status, _) = call(&app, Method::PATCH, "/api/dhcp/static-leases/abc", None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = call(&app, Method::DELETE, "/api/dhcp/static-leases/abc", None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn update_rejects_malformed_json() {
    use axum::body::Body;
    use axum::http::{Request, header};

    let (_backend, app) = test_app();
    let request = Request::builder()
        .method(Method::PUT)
        .uri("/api/dhcp")
        .header(header::HOST, "localhost")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from("{not json"))
        .expect("request");
    let (status, _) = super::send(&app, request).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}
