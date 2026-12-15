//! Backup endpoint handler tests against the fake backend.

use axum::{
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use serde_json::{Value, json};

use super::{FakeBackend, call, raw, send, test_app};

type Mutation = Box<dyn Fn(&mut Value)>;

async fn backup_doc(app: &axum::Router) -> Value {
    let (status, body) = call(app, Method::GET, "/api/backup", None).await;
    assert_eq!(status, StatusCode::OK);
    body
}

/// Backup document with the timestamp zeroed, for before/after comparisons.
async fn stable_state(app: &axum::Router) -> Value {
    let mut doc = backup_doc(app).await;
    doc["createdUnix"] = json!(0);
    doc
}

async fn post_doc(app: &axum::Router, doc: Value) -> (StatusCode, Value) {
    call(app, Method::POST, "/api/backup/restore", Some(doc)).await
}

#[tokio::test]
async fn get_backup_returns_versioned_non_secret_document() {
    let (_backend, app) = test_app();
    let doc = backup_doc(&app).await;
    assert_eq!(doc["format"], "ferrous-backup");
    assert_eq!(doc["version"], 1);
    assert!(doc["createdUnix"].is_i64());
    let data = doc["data"].as_object().expect("data object");
    let keys: Vec<&str> = data.keys().map(String::as_str).collect();
    for expected in [
        "lists", "clients", "guardian", "services", "rules", "blocking", "rewrites", "safety",
        "dns", "dhcp", "queryLog", "devices",
    ] {
        assert!(keys.contains(&expected), "missing data section {expected}");
    }
    assert_eq!(keys.len(), 12, "unexpected extra sections: {keys:?}");

    // Secrets, transient state and counters never leave the backend.
    let text = serde_json::to_string(&doc).expect("serialize");
    for forbidden in [
        "password",
        "secret",
        "token",
        "webhook",
        "paused",
        "blockedRules",
        "lastError",
        "updatedUnix",
        "privateKey",
        "private_key",
    ] {
        assert!(
            !text.contains(forbidden),
            "backup leaked `{forbidden}`: {text}"
        );
    }

    let list = &doc["data"]["lists"][0];
    assert_eq!(list["url"], "https://example.com/hosts.txt");
    assert!(list.get("blockedRules").is_none());
    let client = &doc["data"]["clients"][0];
    assert_eq!(client["ip"], "192.168.1.10");
    assert_eq!(client["quotas"][0]["category"], "gaming");
    assert!(client.get("paused").is_none());
    assert_eq!(
        doc["data"]["guardian"],
        json!({ "alertCategories": ["ads", "adult"] })
    );
    assert_eq!(doc["data"]["queryLog"]["retentionDays"], 7);
    assert!(doc["data"]["dhcp"].get("leases").is_none());
}

#[tokio::test]
async fn restore_round_trip_replaces_managed_configuration() {
    let (backend, app) = test_app();
    let original = backup_doc(&app).await;

    // Mutate managed state away from the backup.
    let _ = call(
        &app,
        Method::POST,
        "/api/rules",
        Some(json!({ "text": "||mutated.example^" })),
    )
    .await;
    let _ = call(
        &app,
        Method::PUT,
        "/api/safety",
        Some(json!({ "safeSearchEnabled": true })),
    )
    .await;
    let _ = call(&app, Method::DELETE, "/api/clients/1", None).await;
    assert_ne!(stable_state(&app).await, {
        let mut doc = original.clone();
        doc["createdUnix"] = json!(0);
        doc
    });

    let (status, summary) = post_doc(&app, original.clone()).await;
    assert_eq!(status, StatusCode::OK, "{summary}");
    assert_eq!(summary["restartRequired"], false);
    assert_eq!(
        summary["restored"],
        json!({
            "lists": 1,
            "clients": 1,
            "quotas": 1,
            "listAssignments": 1,
            "services": 0,
            "rules": 2,
            "rewrites": 0,
            "staticLeases": 1,
            "devices": 0,
            "alertCategories": 2,
        })
    );

    // Lists receive fresh ids on restore and client assignments are remapped.
    let after = stable_state(&app).await;
    let new_id = after["data"]["lists"][0]["id"]
        .as_i64()
        .expect("new list id");
    assert_ne!(new_id, 1);
    let mut expected = original;
    expected["createdUnix"] = json!(0);
    expected["data"]["lists"][0]["id"] = json!(new_id);
    expected["data"]["clients"][0]["listIds"] = json!([new_id]);
    assert_eq!(after, expected);

    // Secrets / accounts on the backend are untouched by restore.
    let snapshot = backend.snapshot();
    assert_eq!(snapshot.password, "secret");
    let (_, guardian) = call(&app, Method::GET, "/api/guardian", None).await;
    assert_eq!(guardian["alertWebhookConfigured"], true);
}

#[tokio::test]
async fn restore_accepts_edited_document_and_applies_sections() {
    let (_backend, app) = test_app();
    let mut doc = backup_doc(&app).await;
    let data = doc["data"].as_object_mut().expect("data");
    data["rules"] = json!([
        { "text": "||ads.example^", "enabled": true, "createdUnix": 1700000000 },
        { "text": "@@||ok.example^", "enabled": false }
    ]);
    data["rewrites"] = json!([
        { "domain": "nas.home.lan", "answer": "192.168.1.10", "kind": "A" }
    ]);
    data["safety"] = json!({ "safeSearchEnabled": true });
    data["blocking"] = json!({ "mode": "nxdomain", "ipv4": null, "ipv6": null });
    data["guardian"] = json!({ "alertCategories": ["adult"] });
    data["queryLog"] = json!({ "retentionDays": 30, "anonymizeClients": true });
    data["lists"] = json!([
        { "id": 7, "url": "https://lists.example/a.txt", "format": "hosts", "intervalHours": 12, "enabled": true, "category": "ads", "action": "block" }
    ]);
    data["clients"] = json!([
        {
            "name": "kid-tablet", "ip": "10.0.0.5", "enabled": true,
            "listIds": [7],
            "quotas": [{ "category": "gaming", "minutes": 45, "daysMask": 31 }],
            "servicesOverride": true,
            "serviceIds": ["youtube"]
        }
    ]);
    data["services"] = json!([
        { "id": "youtube", "schedule": { "daysMask": 31, "startMinute": 60, "endMinute": 120 } }
    ]);
    data["devices"] = json!([
        { "key": "mac:aa:bb:cc:dd:ee:ff", "label": "Kid tablet", "deviceType": "tablet" }
    ]);

    let (status, summary) = post_doc(&app, doc).await;
    assert_eq!(status, StatusCode::OK, "{summary}");
    assert_eq!(summary["restored"]["lists"], 1);
    assert_eq!(summary["restored"]["clients"], 1);
    assert_eq!(summary["restored"]["services"], 1);
    assert_eq!(summary["restored"]["rewrites"], 1);
    assert_eq!(summary["restored"]["devices"], 1);

    let (_, rules) = call(&app, Method::GET, "/api/rules", None).await;
    assert_eq!(rules.as_array().map(Vec::len), Some(2));
    assert_eq!(rules[1]["enabled"], false);
    let (_, rewrites) = call(&app, Method::GET, "/api/rewrites", None).await;
    assert_eq!(rewrites[0]["domain"], "nas.home.lan");
    let (_, safety) = call(&app, Method::GET, "/api/safety", None).await;
    assert_eq!(safety["safeSearchEnabled"], true);
    let (_, blocking) = call(&app, Method::GET, "/api/blocking", None).await;
    assert_eq!(blocking["mode"], "nxdomain");
    let (_, guardian) = call(&app, Method::GET, "/api/guardian", None).await;
    assert_eq!(guardian["alertCategories"], json!(["adult"]));
    let (_, querylog) = call(&app, Method::GET, "/api/querylog/settings", None).await;
    assert_eq!(querylog["retentionDays"], 30);
    assert_eq!(querylog["anonymizeClients"], true);
    let (_, clients) = call(&app, Method::GET, "/api/clients", None).await;
    assert_eq!(clients[0]["name"], "kid-tablet");
    assert_eq!(clients[0]["paused"], false);
    assert_eq!(clients[0]["servicesOverride"], true);
    let (_, services) = call(&app, Method::GET, "/api/services", None).await;
    let youtube = services
        .as_array()
        .and_then(|list| list.iter().find(|s| s["id"] == "youtube"))
        .expect("youtube service");
    assert_eq!(youtube["enabled"], true);
    assert_eq!(youtube["schedule"]["startMinute"], 60);
}

#[tokio::test]
async fn restore_rejects_malformed_documents_without_changing_state() {
    let (_backend, app) = test_app();
    let before = stable_state(&app).await;
    let base = backup_doc(&app).await;

    let cases: Vec<(&str, Mutation)> = vec![
        (
            "wrong format",
            Box::new(|d| d["format"] = json!("other-backup")),
        ),
        ("unsupported version", Box::new(|d| d["version"] = json!(2))),
        ("zero version", Box::new(|d| d["version"] = json!(0))),
        (
            "unknown top-level field",
            Box::new(|d| d["extra"] = json!(true)),
        ),
        (
            "unknown data field",
            Box::new(|d| d["data"]["extra"] = json!([])),
        ),
        (
            "unknown list field",
            Box::new(|d| d["data"]["lists"][0]["blockedRules"] = json!(5)),
        ),
        (
            "missing data section",
            Box::new(|d| {
                d["data"].as_object_mut().expect("data").remove("safety");
            }),
        ),
        (
            "unknown service",
            Box::new(|d| {
                d["data"]["services"] = json!([{ "id": "does-not-exist", "schedule": null }]);
            }),
        ),
        (
            "bad schedule",
            Box::new(|d| {
                d["data"]["services"] = json!([{
                    "id": "youtube",
                    "schedule": { "daysMask": 0, "startMinute": 60, "endMinute": 120 }
                }]);
            }),
        ),
        (
            "bad rule",
            Box::new(|d| {
                d["data"]["rules"] = json!([{ "text": "not a valid rule", "enabled": true }]);
            }),
        ),
        (
            "duplicate rule",
            Box::new(|d| {
                d["data"]["rules"] = json!([
                    { "text": "||ads.example^", "enabled": true },
                    { "text": "||ads.example^", "enabled": false }
                ]);
            }),
        ),
        (
            "bad dns",
            Box::new(|d| d["data"]["dns"]["upstreams"] = json!([])),
        ),
        (
            "unknown dns field",
            Box::new(|d| d["data"]["dns"]["dnssec"] = json!(true)),
        ),
        (
            "bad rewrite",
            Box::new(|d| {
                d["data"]["rewrites"] = json!([
                    { "domain": "bad domain", "answer": "192.168.1.10", "kind": "A" }
                ]);
            }),
        ),
        (
            "bad blocking mode",
            Box::new(|d| d["data"]["blocking"]["mode"] = json!("drop")),
        ),
        (
            "duplicate client ip",
            Box::new(|d| {
                let mut clients = d["data"]["clients"].as_array().expect("clients").clone();
                let mut extra = clients[0].clone();
                extra["name"] = json!("second");
                clients.push(extra);
                d["data"]["clients"] = Value::Array(clients);
            }),
        ),
        (
            "client references unknown list",
            Box::new(|d| d["data"]["clients"][0]["listIds"] = json!([99])),
        ),
        (
            "duplicate list url",
            Box::new(|d| {
                let mut lists = d["data"]["lists"].as_array().expect("lists").clone();
                let mut extra = lists[0].clone();
                extra["id"] = json!(2);
                lists.push(extra);
                d["data"]["lists"] = Value::Array(lists);
            }),
        ),
        (
            "bad dhcp settings",
            Box::new(|d| d["data"]["dhcp"]["settings"]["gateway"] = json!("192.168.1.150")),
        ),
        (
            "duplicate static lease ip",
            Box::new(|d| {
                let mut leases = d["data"]["dhcp"]["staticLeases"]
                    .as_array()
                    .expect("leases")
                    .clone();
                let mut extra = leases[0].clone();
                extra["mac"] = json!("aa:bb:cc:dd:ee:02");
                leases.push(extra);
                d["data"]["dhcp"]["staticLeases"] = Value::Array(leases);
            }),
        ),
        (
            "bad query log retention",
            Box::new(|d| d["data"]["queryLog"]["retentionDays"] = json!(0)),
        ),
        (
            "bad device type",
            Box::new(|d| {
                d["data"]["devices"] = json!([
                    { "key": "mac:aa:bb:cc:dd:ee:ff", "label": null, "deviceType": "toaster" }
                ]);
            }),
        ),
        (
            "bad alert category",
            Box::new(|d| d["data"]["guardian"]["alertCategories"] = json!(["Bad Category!"])),
        ),
    ];

    for (label, mutate) in cases {
        let mut doc = base.clone();
        mutate(&mut doc);
        let (status, body) = post_doc(&app, doc).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{label}: {body}");
        assert!(
            body["error"].as_str().is_some_and(|e| !e.is_empty()),
            "{label}: missing error message"
        );
        assert_eq!(stable_state(&app).await, before, "{label} mutated state");
    }
}

#[tokio::test]
async fn restore_rejects_malformed_json() {
    let (_backend, app) = test_app();
    let before = stable_state(&app).await;
    for raw_body in [
        "{not json",
        "",
        r#"{"format":"ferrous-backup","version":1}"#,
    ] {
        let request = Request::builder()
            .method(Method::POST)
            .uri("/api/backup/restore")
            .header(header::HOST, "localhost")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(raw_body))
            .expect("request");
        let (status, body) = send(&app, request).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "body {raw_body:?}: {body}");
        assert!(body["error"].as_str().is_some_and(|e| !e.is_empty()));
        assert_eq!(stable_state(&app).await, before);
    }

    let request = Request::builder()
        .method(Method::POST)
        .uri("/api/backup/restore")
        .header(header::HOST, "localhost")
        .header(header::CONTENT_TYPE, "text/plain")
        .body(Body::from("hello"))
        .expect("request");
    let (status, _) = send(&app, request).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let _ = raw(
        &app,
        Request::builder().body(Body::empty()).expect("request"),
    )
    .await;
}

#[allow(dead_code)]
fn _keep_fake_backend_type(_: &FakeBackend) {}
