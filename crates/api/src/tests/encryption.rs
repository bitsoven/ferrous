use axum::http::{Method, StatusCode};
use serde_json::{Value, json};

use super::{call, test_app};

const CERT: &str = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n";
const KEY: &str = "-----BEGIN PRIVATE KEY-----\nMIIE\n-----END PRIVATE KEY-----\n";

fn update_body(tls: Option<&str>, doh: Option<&str>, path: &str) -> Value {
    json!({ "tlsListen": tls, "dohListen": doh, "dohPath": path })
}

async fn upload(app: &axum::Router, cert: &str, key: &str) -> (StatusCode, Value) {
    call(
        app,
        Method::POST,
        "/api/encryption/certificate",
        Some(json!({ "certPem": cert, "keyPem": key })),
    )
    .await
}

#[tokio::test]
async fn get_encryption_returns_default_view() {
    let (_backend, app) = test_app();
    let (status, body) = call(&app, Method::GET, "/api/encryption", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body,
        json!({
            "tlsListen": null,
            "dohListen": null,
            "dohPath": "/dns-query",
            "certificateConfigured": false,
            "certificateSource": "none",
            "certificateFingerprint": null,
            "running": { "dot": false, "doh": false }
        })
    );
}

#[tokio::test]
async fn put_encryption_requires_certificate_then_enables_listeners() {
    let (_backend, app) = test_app();
    let body = update_body(Some("127.0.0.1:853"), Some("127.0.0.1:443"), "/dns-query");
    let (status, error) = call(&app, Method::PUT, "/api/encryption", Some(body.clone())).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(
        error["error"]
            .as_str()
            .is_some_and(|m| m.contains("certificate"))
    );

    let (status, uploaded) = upload(&app, CERT, KEY).await;
    assert_eq!(status, StatusCode::OK, "{uploaded}");
    assert_eq!(uploaded["certificateConfigured"], true);
    assert_eq!(uploaded["certificateSource"], "uploaded");

    let (status, saved) = call(&app, Method::PUT, "/api/encryption", Some(body)).await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    assert_eq!(saved["tlsListen"], "127.0.0.1:853");
    assert_eq!(saved["dohListen"], "127.0.0.1:443");
    assert_eq!(saved["running"], json!({ "dot": true, "doh": true }));

    let (status, fetched) = call(&app, Method::GET, "/api/encryption", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(fetched, saved);

    // Disabling both listeners clears running while keeping the certificate.
    let disabled = update_body(None, None, "/dns-query");
    let (status, off) = call(&app, Method::PUT, "/api/encryption", Some(disabled)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(off["tlsListen"], Value::Null);
    assert_eq!(off["dohListen"], Value::Null);
    assert_eq!(off["certificateConfigured"], true);
    assert_eq!(off["running"], json!({ "dot": false, "doh": false }));
}

#[tokio::test]
async fn put_encryption_normalizes_whitespace_and_custom_path() {
    let (_backend, app) = test_app();
    upload(&app, CERT, KEY).await;
    let body = update_body(Some(" 127.0.0.1:8853 "), Some(""), "/custom-query");
    let (status, saved) = call(&app, Method::PUT, "/api/encryption", Some(body)).await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    assert_eq!(saved["tlsListen"], "127.0.0.1:8853");
    assert_eq!(saved["dohListen"], Value::Null);
    assert_eq!(saved["dohPath"], "/custom-query");
}

#[tokio::test]
async fn put_encryption_rejects_invalid_values_and_keeps_prior_state() {
    let (backend, app) = test_app();
    upload(&app, CERT, KEY).await;
    let ok = update_body(Some("127.0.0.1:8853"), None, "/dns-query");
    let (status, _) = call(&app, Method::PUT, "/api/encryption", Some(ok)).await;
    assert_eq!(status, StatusCode::OK);

    let bad_bodies = [
        update_body(Some("not-an-address"), None, "/dns-query"),
        update_body(Some("127.0.0.1:0"), None, "/dns-query"),
        update_body(None, Some("127.0.0.1:0"), "/dns-query"),
        update_body(Some("127.0.0.1:9000"), Some("127.0.0.1:9000"), "/dns-query"),
        update_body(None, None, "dns-query"),
        update_body(None, None, "/dns-query/"),
        update_body(None, None, "/bad path"),
        update_body(None, None, "/"),
        update_body(None, None, "/dns-query?a=b"),
    ];
    for body in bad_bodies {
        let (status, error) = call(&app, Method::PUT, "/api/encryption", Some(body.clone())).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert!(error["error"].is_string(), "{body}");
    }

    // Bind/apply failure from the backend preserves the previous settings.
    backend.set_encryption_apply_error(Some(crate::ApiError::Invalid(
        "cannot bind 127.0.0.1:9001: address in use".into(),
    )));
    let conflict = update_body(Some("127.0.0.1:9001"), None, "/dns-query");
    let (status, error) = call(&app, Method::PUT, "/api/encryption", Some(conflict)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(error["error"].as_str().is_some_and(|m| m.contains("bind")));
    backend.set_encryption_apply_error(None);

    let (_, current) = call(&app, Method::GET, "/api/encryption", None).await;
    assert_eq!(current["tlsListen"], "127.0.0.1:8853");

    // Malformed JSON shape is rejected before the backend runs.
    let (status, _) = call(
        &app,
        Method::PUT,
        "/api/encryption",
        Some(json!({ "tlsListen": "127.0.0.1:853", "dohPath": "/dns-query" })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = call(
        &app,
        Method::PUT,
        "/api/encryption",
        Some(json!({
            "tlsListen": null,
            "dohListen": null,
            "dohPath": "/dns-query",
            "extra": true
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn upload_validates_pem_shape_size_and_match_without_echoing_key() {
    let (_backend, app) = test_app();
    let (status, uploaded) = upload(&app, CERT, KEY).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(uploaded["certificateSource"], "uploaded");
    let text = uploaded.to_string();
    assert!(!text.contains("PRIVATE KEY"), "{text}");
    assert!(!text.contains("BEGIN CERTIFICATE"), "{text}");
    assert!(!text.to_lowercase().contains("keypem"));
    assert!(!text.to_lowercase().contains("certpem"));

    let oversized = "A".repeat(64 * 1024 + 1);
    let cases: Vec<(&str, String, String)> = vec![
        ("empty cert", String::new(), KEY.to_string()),
        ("garbage cert", "not a pem".into(), KEY.to_string()),
        ("garbage key", CERT.to_string(), "not a key".into()),
        ("mismatched key", CERT.to_string(), format!("{KEY}MISMATCH")),
        ("oversized cert", oversized.clone(), KEY.to_string()),
        ("oversized key", CERT.to_string(), oversized),
    ];
    for (name, cert, key) in cases {
        let (status, error) = upload(&app, &cert, &key).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{name}");
        let message = error["error"].as_str().unwrap_or_default();
        assert!(!message.contains("MIIE"), "{name} leaked key: {message}");
    }
}

#[tokio::test]
async fn self_signed_generation_validates_names_and_updates_view() {
    let (backend, app) = test_app();
    upload(&app, CERT, KEY).await;
    let enable = update_body(Some("127.0.0.1:853"), Some("127.0.0.1:443"), "/dns-query");
    call(&app, Method::PUT, "/api/encryption", Some(enable)).await;

    let (status, body) = call(
        &app,
        Method::POST,
        "/api/encryption/certificate/self-signed",
        Some(json!({ "names": ["LocalHost", "127.0.0.1", "localhost"] })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["certificateConfigured"], true);
    assert_eq!(body["certificateSource"], "self-signed");
    assert_eq!(body["running"], json!({ "dot": true, "doh": true }));
    assert!(
        body["certificateFingerprint"]
            .as_str()
            .is_some_and(|fp| fp.len() == 64 && fp.bytes().all(|b| b.is_ascii_hexdigit()))
    );
    assert!(!body.to_string().to_lowercase().contains("pem"));

    let invalid = vec![
        json!({ "names": [] }),
        json!({ "names": ["good.example", "bad name"] }),
        json!({ "names": ["-leading.example"] }),
        json!({ "names": ["*.wildcard.example"] }),
        json!({ "names": (0..33).map(|i| format!("h{i}.example")).collect::<Vec<_>>() }),
    ];
    for body in invalid {
        let (status, _) = call(
            &app,
            Method::POST,
            "/api/encryption/certificate/self-signed",
            Some(body.clone()),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    }
    let _ = backend;
}
