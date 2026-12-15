use axum::http::{Method, StatusCode};
use serde_json::{Value, json};

use super::{call, test_app};

type Mutation = Box<dyn Fn(&mut Value)>;

fn payload() -> Value {
    json!({
        "upstreams": ["1.1.1.1:53"],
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
    })
}

#[tokio::test]
async fn get_dns_returns_default_shape() {
    let (_backend, app) = test_app();
    let (status, body) = call(&app, Method::GET, "/api/dns", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body,
        json!({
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
        })
    );
    let object = body.as_object().expect("object");
    assert!(!object.contains_key("load_balance"));
    assert!(!object.contains_key("enable_ipv6"));
    assert!(
        !object.contains_key("dnssec"),
        "no unvalidated DNSSEC toggle"
    );
}

#[tokio::test]
async fn put_dns_replaces_and_normalizes_settings() {
    let (backend, app) = test_app();
    let mut body = payload();
    body["upstreams"] = json!(["9.9.9.9:53"]);
    body["loadBalance"] = json!("parallel");
    body["fallbackUpstreams"] = json!(["1.1.1.1:53"]);
    body["perDomainUpstreams"] =
        json!([{ "domain": "Corp.Example.", "upstreams": ["8.8.8.8:53"] }]);
    body["privateReverseServers"] = json!(["192.168.1.1:53"]);
    body["cache"] = json!({ "enabled": true, "capacity": 500, "minTtl": 30, "maxTtl": 300 });
    body["enableIpv6"] = json!(false);
    body["allowedClients"] = json!(["192.168.1.10", "10.0.0.0/8"]);
    body["disallowedClients"] = json!(["192.168.1.50"]);
    body["disallowedDomains"] = json!(["Bad.Example.", "bad.example"]);
    body["rateLimit"] = json!({ "enabled": true, "requestsPerSecond": 5, "burst": 10 });
    body["rebindingProtection"] =
        json!({ "enabled": true, "allowedDomains": ["Trusted.Example."] });

    let (status, saved) = call(&app, Method::PUT, "/api/dns", Some(body)).await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    assert_eq!(saved["upstreams"], json!(["9.9.9.9:53"]));
    assert_eq!(saved["loadBalance"], "parallel");
    assert_eq!(saved["perDomainUpstreams"][0]["domain"], "corp.example");
    assert_eq!(saved["disallowedDomains"], json!(["bad.example"]));
    assert_eq!(
        saved["rebindingProtection"]["allowedDomains"],
        json!(["trusted.example"])
    );
    assert_eq!(saved["cache"]["capacity"], 500);
    assert_eq!(saved["enableIpv6"], false);
    assert_eq!(saved["rateLimit"]["requestsPerSecond"], 5);

    let (status, fetched) = call(&app, Method::GET, "/api/dns", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(fetched, saved);
    let _ = backend;
}

#[tokio::test]
async fn put_dns_rejects_malformed_json_shape() {
    let (_backend, app) = test_app();

    let mut missing = payload();
    missing
        .as_object_mut()
        .expect("object")
        .remove("enableIpv6");
    let (status, error) = call(&app, Method::PUT, "/api/dns", Some(missing)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(
        error["error"]
            .as_str()
            .is_some_and(|m| m.contains("invalid"))
    );

    let mut unknown = payload();
    unknown["dnssec"] = json!(true);
    let (status, _) = call(&app, Method::PUT, "/api/dns", Some(unknown)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let mut mode = payload();
    mode["loadBalance"] = json!("round-robin");
    let (status, _) = call(&app, Method::PUT, "/api/dns", Some(mode)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let mut nested_unknown = payload();
    nested_unknown["cache"]["optimistic"] = json!(true);
    let (status, _) = call(&app, Method::PUT, "/api/dns", Some(nested_unknown)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn put_dns_rejects_invalid_values() {
    let (_backend, app) = test_app();
    let cases: Vec<(&str, Mutation)> = vec![
        ("empty upstreams", Box::new(|v| v["upstreams"] = json!([]))),
        (
            "empty upstream entry",
            Box::new(|v| v["upstreams"] = json!([""])),
        ),
        (
            "capacity too large",
            Box::new(|v| v["cache"]["capacity"] = json!(1_000_001)),
        ),
        (
            "ttl too large",
            Box::new(|v| v["cache"]["maxTtl"] = json!(604_801)),
        ),
        (
            "min ttl over max",
            Box::new(|v| {
                v["cache"]["minTtl"] = json!(100);
                v["cache"]["maxTtl"] = json!(50);
            }),
        ),
        (
            "zero rps",
            Box::new(|v| v["rateLimit"]["requestsPerSecond"] = json!(0)),
        ),
        (
            "zero burst",
            Box::new(|v| v["rateLimit"]["burst"] = json!(0)),
        ),
        (
            "bad client cidr",
            Box::new(|v| v["allowedClients"] = json!(["10.0.0.1/33"])),
        ),
        (
            "bad domain",
            Box::new(|v| v["disallowedDomains"] = json!(["*.bad.example"])),
        ),
        (
            "empty per-domain upstreams",
            Box::new(|v| {
                v["perDomainUpstreams"] = json!([{ "domain": "example.com", "upstreams": [] }])
            }),
        ),
    ];

    for (label, mutate) in cases {
        let mut body = payload();
        mutate(&mut body);
        let (status, response) = call(&app, Method::PUT, "/api/dns", Some(body)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{label}: {response}");
        assert!(
            response["error"]
                .as_str()
                .is_some_and(|message| message.starts_with("invalid:")),
            "{label}: {response}"
        );
    }

    // Rejected updates must not alter the stored settings.
    let (status, current) = call(&app, Method::GET, "/api/dns", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(current["upstreams"], json!(["udp://1.1.1.1:53"]));
}
